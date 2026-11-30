//! Dedicated terminal-input thread.
//!
//! crossterm's `poll`/`read` block, so they run on a plain OS thread (not
//! the blocking pool, which runtime shutdown would wait on) and feed a
//! channel. The pump can be parked so a suspended child process owns stdin
//! exclusively: `pause` returns only once the thread has stopped reading.

use crossterm::event::{self, Event};
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

const POLL: Duration = Duration::from_millis(50);
const PARK_WAIT: Duration = Duration::from_secs(2);

#[derive(Debug, Default)]
struct Flags {
    paused: bool,
    parked: bool,
    stop: bool,
}

#[derive(Debug, Default)]
struct Shared {
    flags: Mutex<Flags>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Flags> {
        self.flags.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Handle to the input thread.
#[derive(Debug)]
pub struct InputPump {
    shared: Arc<Shared>,
}

impl InputPump {
    /// Start reading terminal events into `tx`. Read errors are forwarded
    /// once and end the thread (the terminal is gone).
    #[must_use]
    pub fn spawn(tx: UnboundedSender<io::Result<Event>>) -> Self {
        let shared = Arc::new(Shared::default());
        let worker = Arc::clone(&shared);
        std::thread::spawn(move || pump(&worker, &tx));
        Self { shared }
    }

    /// Stop reading and wait until the thread is parked.
    pub fn pause(&self) {
        let mut flags = self.shared.lock();
        flags.paused = true;
        self.shared.changed.notify_all();
        while !flags.parked && !flags.stop {
            let (next, timeout) = self
                .shared
                .changed
                .wait_timeout(flags, PARK_WAIT)
                .unwrap_or_else(PoisonError::into_inner);
            flags = next;
            if timeout.timed_out() {
                break;
            }
        }
    }

    /// Resume reading.
    pub fn resume(&self) {
        let mut flags = self.shared.lock();
        flags.paused = false;
        self.shared.changed.notify_all();
    }

    /// End the thread at its next poll.
    pub fn stop(&self) {
        let mut flags = self.shared.lock();
        flags.stop = true;
        self.shared.changed.notify_all();
    }
}

impl Drop for InputPump {
    fn drop(&mut self) {
        self.stop();
    }
}

fn pump(shared: &Shared, tx: &UnboundedSender<io::Result<Event>>) {
    loop {
        {
            let mut flags = shared.lock();
            if flags.paused && !flags.stop {
                flags.parked = true;
                shared.changed.notify_all();
                while flags.paused && !flags.stop {
                    flags = shared
                        .changed
                        .wait(flags)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                flags.parked = false;
            }
            if flags.stop {
                return;
            }
        }
        let next = match event::poll(POLL) {
            Ok(false) => continue,
            Ok(true) => event::read(),
            Err(error) => Err(error),
        };
        let failed = next.is_err();
        if tx.send(next).is_err() || failed {
            return;
        }
    }
}

/// Discard input typed while a child owned the terminal (up to 64 events).
pub fn drain_pending() {
    for _ in 0..64 {
        if !event::poll(Duration::ZERO).unwrap_or(false) {
            break;
        }
        let _ = event::read();
    }
}
