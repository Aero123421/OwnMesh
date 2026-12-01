//! Setup wizard keys and the results of terminal-borrowing jobs.

use super::{begin_list, begin_setup, fetch_agent, load_local, restart_agent_probe, IpcList};
use crate::action::{DecisionOutcome, SuspendOutcome};
use crate::effect::Effect;
use crate::i18n::Msg;
use crate::sanitize::SafeText;
use crate::state::wizard::{Enrollment, SetupStatus};
use crate::state::{
    AgentLink, AppState, Overlay, SetupOutcome, ToastTone, WizardState, WizardStep,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Agent re-checks after setup started the service (500 ms apart).
const AGENT_WAIT_CHECKS: u8 = 10;
const AGENT_WAIT_DELAY_MS: u64 = 500;

pub(super) fn on_paste(wizard: &mut WizardState, text: &str) {
    if wizard.step == WizardStep::Server {
        wizard.push_url_text(text);
    }
}

pub(super) fn on_key(
    state: &mut AppState,
    mut wizard: WizardState,
    key: KeyEvent,
    fx: &mut Vec<Effect>,
) -> Option<Overlay> {
    let typing = wizard.step == WizardStep::Server;
    match key.code {
        KeyCode::Esc => match wizard.step {
            WizardStep::Welcome | WizardStep::Done => return None,
            WizardStep::Preparing => {}
            step => {
                wizard.step = step.back();
                wizard.error = None;
            }
        },
        KeyCode::Backspace if typing => {
            wizard.url.pop();
            wizard.error = None;
        }
        KeyCode::Backspace if !matches!(wizard.step, WizardStep::Done | WizardStep::Preparing) => {
            wizard.step = wizard.step.back();
            wizard.error = None;
        }
        KeyCode::Up | KeyCode::Down => {
            let forward = key.code == KeyCode::Down;
            match wizard.step {
                WizardStep::Language => wizard.cycle_lang(forward),
                WizardStep::Preset => wizard.cycle_preset(forward),
                _ => {}
            }
        }
        KeyCode::Enter => return enter(state, wizard, fx),
        KeyCode::Char(ch) if typing && !key.modifiers.contains(KeyModifiers::CONTROL) => {
            wizard.push_url_text(ch.encode_utf8(&mut [0; 4]));
        }
        _ => {}
    }
    Some(Overlay::Wizard(wizard))
}

fn enter(state: &mut AppState, mut wizard: WizardState, fx: &mut Vec<Effect>) -> Option<Overlay> {
    match wizard.step {
        WizardStep::Welcome | WizardStep::Preset => wizard.step = wizard.step.next(),
        WizardStep::Server => {
            match ownmesh_config::validate_control_plane_base_url(wizard.url.trim()) {
                Ok(url) => {
                    wizard.url = url;
                    wizard.error = None;
                    wizard.step = wizard.step.next();
                }
                Err(error) => wizard.error = Some(SafeText::new(&error.to_string())),
            }
        }
        WizardStep::Language => {
            state.lang = wizard.lang;
            wizard.step = wizard.step.next();
        }
        WizardStep::Confirm => {
            let current = state.snapshot().and_then(|s| s.server_url.clone());
            match wizard.build_request(current.as_deref(), setup_status(state)) {
                Ok(request) => {
                    wizard.step = WizardStep::Preparing;
                    wizard.error = None;
                    begin_setup(state, request, fx);
                }
                Err(error) => wizard.error = Some(error),
            }
        }
        WizardStep::Preparing => {}
        WizardStep::Done => return None,
    }
    Some(Overlay::Wizard(wizard))
}

/// What setup still has to do, from observed (not assumed) state. Unknown
/// local state counts as missing so setup never skips a needed step.
fn setup_status(state: &AppState) -> SetupStatus {
    let local = state.snapshot();
    let enrollment = match local {
        Some(s) if s.account_present && s.device_id.is_some() => Enrollment::AccountAndDevice,
        Some(s) if s.account_present => Enrollment::Account,
        _ => Enrollment::Missing,
    };
    let agent_running = matches!(
        state.agent_link(),
        AgentLink::Connected | AgentLink::Refused
    );
    SetupStatus {
        enrollment,
        agent_ready: agent_running && local.is_some_and(|s| s.service_installed),
    }
}

/// Show the wizard's result page with `outcome`.
pub(super) fn finish_wizard(state: &mut AppState, outcome: SetupOutcome) {
    if outcome == SetupOutcome::Complete {
        state.agent_wait = AGENT_WAIT_CHECKS;
    }
    match &mut state.overlay {
        Some(Overlay::Wizard(wizard)) => {
            wizard.step = WizardStep::Done;
            wizard.outcome = Some(outcome);
        }
        _ => state.overlay = Some(Overlay::Wizard(WizardState::finished(state.lang, outcome))),
    }
}

pub(super) fn on_suspended(state: &mut AppState, outcome: SuspendOutcome, fx: &mut Vec<Effect>) {
    match outcome {
        SuspendOutcome::Setup(outcome) => {
            state.pending_setup = None;
            let started = outcome == SetupOutcome::Complete;
            finish_wizard(state, outcome);
            load_local(state, fx);
            // A probe started before setup must not vouch for the result.
            restart_agent_probe(state, fx, if started { AGENT_WAIT_DELAY_MS } else { 0 });
        }
        SuspendOutcome::Reauthenticated(ok) => {
            let (msg, tone) = if ok {
                (Msg::ReauthOk, ToastTone::Success)
            } else {
                (Msg::ReauthFailed, ToastTone::Error)
            };
            state.notify(msg, tone, None);
            load_local(state, fx);
            fetch_agent(state, fx, 0);
        }
        SuspendOutcome::Decision(outcome) => {
            let (msg, tone) = match outcome {
                DecisionOutcome::Applied => (Msg::ApprovalsApplied, ToastTone::Success),
                DecisionOutcome::Failed => (Msg::ApprovalsFailed, ToastTone::Error),
                DecisionOutcome::TimedOut => (Msg::ApprovalsTimedOut, ToastTone::Warning),
                DecisionOutcome::Cancelled => (Msg::ApprovalsCancelled, ToastTone::Warning),
            };
            state.notify(msg, tone, None);
            if state.agent_link() == AgentLink::Connected {
                begin_list(state, IpcList::Approvals, fx);
            } else {
                fetch_agent(state, fx, 0);
            }
        }
    }
}

/// Keep re-checking the Agent for a few seconds after setup started it.
pub(super) fn agent_wait_step(state: &mut AppState, fx: &mut Vec<Effect>, connected: bool) {
    if connected {
        state.agent_wait = 0;
    } else if state.agent_wait > 0 {
        state.agent_wait -= 1;
        fetch_agent(state, fx, AGENT_WAIT_DELAY_MS);
    }
}
