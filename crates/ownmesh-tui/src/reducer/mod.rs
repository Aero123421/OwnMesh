//! Pure TEA reducer: `reduce(&mut AppState, Action) -> Vec<Effect>`.
//!
//! No I/O, no clocks, no environment: every side effect is returned as an
//! [`Effect`] and every result comes back as an [`Action`], so the whole UI
//! state machine is testable without Tokio, disk, or network.

mod data;
mod keys;
mod overlay;
mod wizard;

use crate::action::Action;
use crate::effect::Effect;
use crate::state::wizard::{ConfigWrite, Identity};
use crate::state::{
    AgentLink, AppState, AsyncSlot, Fault, FaultKind, Overlay, Phase, SetupRequest, View,
    WizardState,
};
use ownmesh_policy::AccessPreset;

/// Effects to run at startup: read local state, probe the Agent.
pub fn init(state: &mut AppState) -> Vec<Effect> {
    let mut fx = Vec::new();
    load_local(state, &mut fx);
    fetch_agent(state, &mut fx, 0);
    fx
}

/// Apply one action and return the I/O it requires.
pub fn reduce(state: &mut AppState, action: Action) -> Vec<Effect> {
    let mut fx = Vec::new();
    match action {
        Action::Key(key) => keys::on_key(state, key, &mut fx),
        Action::Paste(text) => keys::on_paste(state, &text),
        Action::Resize => {}
        Action::Tick => on_tick(state),
        Action::RefreshDue => fetch_agent(state, &mut fx, 0),
        Action::Loaded(loaded) => data::on_loaded(state, loaded, &mut fx),
        Action::Suspended(outcome) => wizard::on_suspended(state, outcome, &mut fx),
    }
    fx
}

fn on_tick(state: &mut AppState) {
    state.spinner = state.spinner.wrapping_add(1);
    if let Some(toast) = &mut state.toast {
        toast.ticks_left = toast.ticks_left.saturating_sub(1);
        if toast.ticks_left == 0 {
            state.toast = None;
        }
    }
}

fn load_local(state: &mut AppState, fx: &mut Vec<Effect>) {
    let req = state.issue();
    state.local.begin(req);
    fx.push(Effect::LoadLocal(req));
}

/// Probe `daemon.status` unless a probe is already in flight.
fn fetch_agent(state: &mut AppState, fx: &mut Vec<Effect>, delay_ms: u64) {
    if !state.agent.is_loading() {
        restart_agent_probe(state, fx, delay_ms);
    }
}

/// Probe now, superseding any in-flight probe (its reply becomes stale).
fn restart_agent_probe(state: &mut AppState, fx: &mut Vec<Effect>, delay_ms: u64) {
    let req = state.issue();
    state.agent.begin(req);
    fx.push(Effect::FetchAgent { req, delay_ms });
}

/// Lists served by the local Agent over IPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IpcList {
    Approvals,
    Sessions,
    Workspaces,
    Transfers,
}

impl IpcList {
    const ALL: [IpcList; 4] = [
        Self::Approvals,
        Self::Sessions,
        Self::Workspaces,
        Self::Transfers,
    ];

    fn for_view(view: View) -> Option<Self> {
        Self::ALL.into_iter().find(|list| list.view() == view)
    }

    fn view(self) -> View {
        match self {
            Self::Approvals => View::Approvals,
            Self::Sessions => View::Sessions,
            Self::Workspaces => View::Workspaces,
            Self::Transfers => View::Transfers,
        }
    }
}

fn begin_list(state: &mut AppState, list: IpcList, fx: &mut Vec<Effect>) {
    let req = state.issue();
    let effect = match list {
        IpcList::Approvals => {
            state.approvals.slot.begin(req);
            Effect::FetchApprovals(req)
        }
        IpcList::Sessions => {
            state.sessions.slot.begin(req);
            Effect::FetchSessions(req)
        }
        IpcList::Workspaces => {
            state.workspaces.slot.begin(req);
            Effect::FetchWorkspaces(req)
        }
        IpcList::Transfers => {
            state.transfers.slot.begin(req);
            Effect::FetchTransfers(req)
        }
    };
    fx.push(effect);
}

/// Whether a list should be (re)loaded after the Agent answered.
///
/// Approvals always reload (they feed the header count); other lists reload
/// when never loaded, when blocked by an unreachable Agent, or when shown.
fn list_wants_load(state: &AppState, list: IpcList) -> bool {
    let active = state.view == list.view();
    match list {
        IpcList::Approvals => !state.approvals.slot.is_loading(),
        IpcList::Sessions => wants_load(&state.sessions.slot, active),
        IpcList::Workspaces => wants_load(&state.workspaces.slot, active),
        IpcList::Transfers => wants_load(&state.transfers.slot, active),
    }
}

fn wants_load<T>(slot: &AsyncSlot<T>, active: bool) -> bool {
    let blocked = slot
        .fault()
        .is_some_and(|f| matches!(f.kind, FaultKind::AgentOffline | FaultKind::AgentRefused));
    !slot.is_loading() && (active || blocked || matches!(slot.phase(), Phase::Idle))
}

/// Mark every Agent-backed list as unknown because the Agent is unreachable.
fn block_lists(state: &mut AppState, fault: &Fault) {
    state.approvals.slot.fail_now(fault.clone());
    state.sessions.slot.fail_now(fault.clone());
    state.workspaces.slot.fail_now(fault.clone());
    state.transfers.slot.fail_now(fault.clone());
}

/// Explicit refresh of the active view (`r`, palette).
fn refresh_view(state: &mut AppState, fx: &mut Vec<Effect>) {
    match state.view {
        View::Overview | View::Settings | View::Passkeys => {
            load_local(state, fx);
            fetch_agent(state, fx, 0);
        }
        View::Devices => refresh_devices(state, fx),
        View::Diagnostics => {
            let req = state.issue();
            state.diagnostics.slot.begin(req);
            fx.push(Effect::RunDoctor(req));
        }
        View::Activity => {}
        view => {
            if let Some(list) = IpcList::for_view(view) {
                if state.agent_link() == AgentLink::Connected {
                    begin_list(state, list, fx);
                }
                fetch_agent(state, fx, 0);
            }
        }
    }
}

/// Devices hit the network, so they load only on explicit request and only
/// when a server and a recorded login exist.
fn refresh_devices(state: &mut AppState, fx: &mut Vec<Effect>) {
    let blocker = match state.snapshot() {
        None => Some(FaultKind::Other),
        Some(local) if local.server_url.is_none() => Some(FaultKind::NotConfigured),
        Some(local) if !local.account_present => Some(FaultKind::SignInRequired),
        Some(_) => None,
    };
    match blocker {
        Some(FaultKind::Other) => load_local(state, fx),
        Some(kind) => state.devices.slot.fail_now(Fault::bare(kind)),
        None => {
            let req = state.issue();
            state.devices.slot.begin(req);
            fx.push(Effect::FetchDevices(req));
        }
    }
}

/// Switch views; Agent-backed lists load lazily the first time.
fn switch_view(state: &mut AppState, view: View, fx: &mut Vec<Effect>) {
    state.view = view;
    if let Some(list) = IpcList::for_view(view) {
        if state.agent_link() == AgentLink::Connected && list_wants_load(state, list) {
            begin_list(state, list, fx);
        }
    }
}

/// A fresh wizard seeded from the observed local state.
fn new_wizard(state: &AppState) -> WizardState {
    let preset = state
        .baseline()
        .map_or(AccessPreset::Recommended, |b| b.preset);
    let url = state.snapshot().and_then(|s| s.server_url.as_deref());
    WizardState::new(state.lang, preset, url)
}

fn open_wizard(state: &mut AppState) {
    state.overlay = Some(Overlay::Wizard(new_wizard(state)));
}

/// Start setup work: interactive steps first pass a custody inspection;
/// configuration-only changes are written without leaving the UI.
fn begin_setup(state: &mut AppState, request: SetupRequest, fx: &mut Vec<Effect>) {
    let req = state.issue();
    if request.is_interactive() {
        fx.push(Effect::InspectCustody(req));
    } else {
        fx.push(Effect::ApplyConfig {
            req,
            request: request.clone(),
        });
    }
    state.pending_setup = Some((req, request));
}

/// The repair request behind "Repair Agent": install and start only.
fn agent_repair_request(state: &AppState) -> SetupRequest {
    SetupRequest {
        control_plane_url: state
            .snapshot()
            .and_then(|s| s.server_url.clone())
            .unwrap_or_default(),
        lang: state.lang,
        preset: state
            .baseline()
            .map_or(AccessPreset::Recommended, |b| b.preset),
        config: ConfigWrite::Keep,
        identity: Identity::Keep,
        install_agent: true,
    }
}

#[cfg(test)]
mod setup_tests;
#[cfg(test)]
mod tests;
