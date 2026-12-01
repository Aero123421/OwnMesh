//! Worker results. Each is accepted only if it answers the latest request.

use super::wizard::{agent_wait_step, finish_wizard};
use super::{begin_list, block_lists, list_wants_load, open_wizard, IpcList};
use crate::action::Loaded;
use crate::effect::{Effect, SuspendJob};
use crate::i18n::Msg;
use crate::model::{CustodyFinding, CustodyPrompt};
use crate::sanitize::SafeText;
use crate::state::{AppState, CustodyState, Overlay, SetupOutcome, Startup, ToastTone};

pub(super) fn on_loaded(state: &mut AppState, loaded: Loaded, fx: &mut Vec<Effect>) {
    match loaded {
        Loaded::Local(req, result) => {
            if state.local.resolve(req, result) {
                after_local(state);
            }
        }
        Loaded::Agent(req, result) => {
            let fault = result.as_ref().err().cloned();
            if !state.agent.resolve(req, result) {
                return;
            }
            match fault {
                None => {
                    agent_wait_step(state, fx, true);
                    for list in IpcList::ALL {
                        if list_wants_load(state, list) {
                            begin_list(state, list, fx);
                        }
                    }
                }
                Some(fault) => {
                    block_lists(state, &fault);
                    agent_wait_step(state, fx, false);
                }
            }
        }
        Loaded::Approvals(req, result) => {
            state.approvals.resolve(req, result.map(|rows| (rows, ())));
        }
        Loaded::Sessions(req, result) => {
            state.sessions.resolve(req, result.map(|rows| (rows, ())));
        }
        Loaded::Workspaces(req, result) => {
            state.workspaces.resolve(req, result);
        }
        Loaded::Transfers(req, result) => {
            state.transfers.resolve(req, result.map(|rows| (rows, ())));
        }
        Loaded::Devices(req, result) => {
            state.devices.resolve(req, result);
        }
        Loaded::Doctor(req, result) => {
            state.diagnostics.resolve(req, result);
        }
        Loaded::SettingsSaved(req, result) => settings_saved(state, req, result),
        Loaded::Custody(req, result) => custody_inspected(state, req, result, fx),
        Loaded::CustodyRepaired(req, result) => custody_repaired(state, req, result, fx),
        Loaded::ConfigApplied(req, result) => {
            if state.pending_setup.as_ref().is_some_and(|(r, _)| *r == req) {
                state.pending_setup = None;
                let outcome = match result {
                    Ok(()) => SetupOutcome::Complete,
                    Err(detail) => SetupOutcome::Failed(detail),
                };
                finish_wizard(state, outcome);
                super::load_local(state, fx);
            }
        }
    }
}

/// The first local read decides language and onboarding.
fn after_local(state: &mut AppState) {
    let Startup::Pending {
        lang_from_cli,
        force_wizard,
    } = state.startup
    else {
        return;
    };
    state.startup = Startup::Settled;
    if !lang_from_cli {
        if let Some(baseline) = state.baseline() {
            state.lang = baseline.lang;
        }
    }
    if (force_wizard || state.needs_onboarding() == Some(true)) && state.overlay.is_none() {
        open_wizard(state);
    }
}

fn settings_saved(
    state: &mut AppState,
    req: crate::state::ReqId,
    result: Result<crate::model::SettingsBaseline, SafeText>,
) {
    if state.settings.saving != Some(req) {
        return;
    }
    state.settings.saving = None;
    match result {
        Ok(baseline) => {
            if let Some(Ok(saved)) = state.local.data_mut().map(|s| s.settings.as_mut()) {
                *saved = baseline;
            }
            state.settings.preset = None;
            state.settings.error = None;
            state.notify(Msg::SettingsSaved, ToastTone::Success, None);
        }
        Err(detail) => {
            state.settings.error = Some(detail.clone());
            state.notify(Msg::SettingsNotSaved, ToastTone::Error, Some(detail));
        }
    }
}

fn custody_inspected(
    state: &mut AppState,
    req: crate::state::ReqId,
    result: Result<Vec<CustodyFinding>, SafeText>,
    fx: &mut Vec<Effect>,
) {
    let Some((_, request)) = state.pending_setup.take_if(|(r, _)| *r == req) else {
        return;
    };
    match result {
        Ok(findings) if findings.is_empty() => {
            fx.push(Effect::Suspend(SuspendJob::Setup(request)));
        }
        Ok(findings) => {
            state.overlay = Some(Overlay::Custody(CustodyState {
                prompt: CustodyPrompt::for_findings(&findings),
                findings,
                error: None,
                then: request,
                repairing: None,
            }));
        }
        Err(error) => {
            state.overlay = Some(Overlay::Custody(CustodyState {
                findings: Vec::new(),
                prompt: CustodyPrompt::Unknown,
                error: Some(error),
                then: request,
                repairing: None,
            }));
        }
    }
}

fn custody_repaired(
    state: &mut AppState,
    req: crate::state::ReqId,
    result: Result<Vec<CustodyFinding>, SafeText>,
    fx: &mut Vec<Effect>,
) {
    let Some(Overlay::Custody(custody)) = &mut state.overlay else {
        return;
    };
    if custody.repairing != Some(req) {
        return;
    }
    custody.repairing = None;
    match result {
        Ok(remaining) if remaining.is_empty() => {
            let request = custody.then.clone();
            state.overlay = None;
            state.notify(Msg::CustodyRepaired, ToastTone::Success, None);
            fx.push(Effect::Suspend(SuspendJob::Setup(request)));
        }
        Ok(remaining) => {
            custody.prompt = CustodyPrompt::for_findings(&remaining);
            custody.findings = remaining;
            custody.error = Some(SafeText::new(crate::i18n::t(
                state.lang,
                Msg::CustodyStillBlocked,
            )));
        }
        Err(error) => custody.error = Some(error),
    }
}
