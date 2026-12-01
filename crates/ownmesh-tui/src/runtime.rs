//! Async event loop: one `tokio::select!` over terminal input, worker
//! results, timers, and signals. Frames are drawn only when something
//! changed; the tick timer runs only while animating or showing a toast.
//! Every exit path, including signals, restores raw mode and the screen.

use crate::action::Action;
use crate::effect::{Effect, SuspendJob};
use crate::input::{drain_pending, InputPump};
use crate::reducer;
use crate::signals::{Signal, Signals};
use crate::state::AppState;
use crate::terminal::{create_ratatui, TerminalGuard};
use crate::ui;
use crate::worker::suspend::{self, JobContext};
use crate::worker::Worker;
use crossterm::event::{Event, KeyEventKind};
use ownmesh_config::OwnMeshPaths;
use ownmesh_domain::ExitCode;
use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{interval, interval_at, Instant, MissedTickBehavior};

/// Animation and toast clock.
pub const TICK: Duration = Duration::from_millis(100);
/// Local Agent poll (status + approvals; never the network).
pub const REFRESH: Duration = Duration::from_secs(5);

type Term = ratatui::Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>;

/// How the loop ended.
enum End {
    Quit,
    Signal(Signal),
    InputLost(io::Error),
}

fn to_action(event: Event) -> Option<Action> {
    match event {
        Event::Key(key) if key.kind != KeyEventKind::Release => Some(Action::Key(key)),
        Event::Paste(text) => Some(Action::Paste(text)),
        Event::Resize(_, _) => Some(Action::Resize),
        _ => None,
    }
}

/// Run the interactive UI until quit, signal, or terminal loss.
pub async fn run(mut state: AppState, paths: OwnMeshPaths, cli: Option<PathBuf>) -> ExitCode {
    let mut signals = match Signals::new() {
        Ok(signals) => signals,
        Err(error) => {
            eprintln!("ownmesh-tui: cannot install signal handlers: {error}");
            return ExitCode::Internal;
        }
    };
    let mut guard = match TerminalGuard::enter() {
        Ok(guard) => guard,
        Err(error) => {
            eprintln!("failed to enter raw terminal mode: {error}");
            return ExitCode::Internal;
        }
    };
    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let pump = InputPump::spawn(input_tx);
    let (action_tx, action_rx) = mpsc::unbounded_channel();
    let context = JobContext {
        paths: paths.clone(),
        cli: cli.clone(),
        lang: state.lang,
    };
    let worker = Worker::new(paths, cli, action_tx);
    let mut channels = Channels {
        input: input_rx,
        actions: action_rx,
    };
    let end = match create_ratatui() {
        Ok(mut term) => {
            let mut io = Io {
                guard: &mut guard,
                term: &mut term,
                pump: &pump,
                signals: &mut signals,
            };
            event_loop(&mut state, &worker, context, &mut channels, &mut io).await
        }
        Err(error) => Err(error),
    };
    pump.stop();
    if let Err(error) = guard.restore() {
        eprintln!("warning: terminal restore incomplete: {error}");
    }
    match end {
        Ok(End::Quit) => ExitCode::Success,
        Ok(End::Signal(signal)) => {
            tracing::info!(?signal, "exiting on signal");
            ExitCode::TimeoutCancelled
        }
        Ok(End::InputLost(error)) => {
            eprintln!("terminal input unavailable ({error}); exiting OwnMesh TUI");
            ExitCode::TimeoutCancelled
        }
        Err(error) => {
            eprintln!("ownmesh-tui: terminal error: {error}");
            ExitCode::Internal
        }
    }
}

struct Channels {
    input: mpsc::UnboundedReceiver<io::Result<Event>>,
    actions: mpsc::UnboundedReceiver<Action>,
}

struct Io<'a> {
    guard: &'a mut TerminalGuard,
    term: &'a mut Term,
    pump: &'a InputPump,
    signals: &'a mut Signals,
}

async fn event_loop(
    state: &mut AppState,
    worker: &Worker,
    mut context: JobContext,
    channels: &mut Channels,
    io: &mut Io<'_>,
) -> io::Result<End> {
    let mut tick = interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut refresh = interval_at(Instant::now() + REFRESH, REFRESH);
    refresh.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut pending: VecDeque<Effect> = reducer::init(state).into();
    let mut dirty = true;
    loop {
        while let Some(effect) = pending.pop_front() {
            match effect {
                Effect::Suspend(job) => {
                    context.lang = state.lang;
                    match suspend_for(job, &context, io).await? {
                        Ok(outcome) => {
                            pending.extend(reducer::reduce(state, Action::Suspended(outcome)));
                        }
                        Err(signal) => return Ok(End::Signal(signal)),
                    }
                    dirty = true;
                }
                other => {
                    tracing::debug!(?other, "effect");
                    worker.spawn(other);
                }
            }
        }
        if state.quit {
            return Ok(End::Quit);
        }
        if dirty {
            io.term.draw(|frame| ui::draw(frame, state))?;
            dirty = false;
        }
        let action = tokio::select! {
            signal = io.signals.recv() => return Ok(End::Signal(signal)),
            input = channels.input.recv() => match input {
                Some(Ok(event)) => to_action(event),
                Some(Err(error)) => return Ok(End::InputLost(error)),
                None => return Ok(End::InputLost(io::Error::other("input thread ended"))),
            },
            Some(action) = channels.actions.recv() => Some(action),
            _ = tick.tick(), if state.needs_tick() => Some(Action::Tick),
            _ = refresh.tick() => Some(Action::RefreshDue),
        };
        if let Some(action) = action {
            pending.extend(reducer::reduce(state, action));
            dirty = true;
        }
    }
}

/// Hand the terminal to a CLI job and take it back. `Err(signal)` means a
/// terminating signal arrived; the job was cancelled first.
async fn suspend_for(
    job: SuspendJob,
    context: &JobContext,
    io: &mut Io<'_>,
) -> io::Result<Result<crate::action::SuspendOutcome, Signal>> {
    io.pump.pause();
    io.guard.restore()?;
    let cancel = Arc::new(AtomicBool::new(false));
    let job_cancel = Arc::clone(&cancel);
    let job_context = context.clone();
    let mut handle =
        tokio::task::spawn_blocking(move || suspend::run(&job_context, job, &job_cancel));
    let mut fatal = None;
    let joined = loop {
        tokio::select! {
            joined = &mut handle => break joined,
            signal = io.signals.recv() => {
                // Ctrl+C in the child's terminal cancels the job and returns
                // to the UI; SIGTERM / SIGHUP end the program after cleanup.
                cancel.store(true, Ordering::SeqCst);
                if signal != Signal::Interrupt {
                    fatal = Some(signal);
                }
            }
        }
    };
    if let Some(signal) = fatal {
        return Ok(Err(signal));
    }
    *io.guard = TerminalGuard::enter()?;
    io.term.clear()?;
    drain_pending();
    io.pump.resume();
    let outcome = joined.map_err(|error| io::Error::other(error.to_string()))?;
    Ok(Ok(outcome))
}
