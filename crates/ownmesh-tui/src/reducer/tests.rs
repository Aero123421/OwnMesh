//! Pure reducer tests: no Tokio, no disk, no network.

use super::{init, reduce};
use crate::action::{Action, DecisionOutcome, Loaded, SuspendOutcome};
use crate::effect::{Effect, SuspendJob};
use crate::i18n::{Lang, Msg};
use crate::model::{
    ApprovalRow, ApprovalStatus, DaemonInfo, LocalSnapshot, SessionRow, SettingsBaseline,
};
use crate::sanitize::SafeText;
use crate::state::{
    AgentLink, AppState, Decision, Fault, FaultKind, Overlay, Pane, ReqId, StartOptions, View,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ownmesh_policy::AccessPreset;

pub(super) fn fresh() -> AppState {
    AppState::new(StartOptions::default())
}

pub(super) fn key(code: KeyCode) -> Action {
    Action::Key(KeyEvent::new(code, KeyModifiers::NONE))
}

pub(super) fn ch(c: char) -> Action {
    key(KeyCode::Char(c))
}

pub(super) fn ctrl(c: char) -> Action {
    Action::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL))
}

pub(super) fn daemon() -> DaemonInfo {
    DaemonInfo {
        version: SafeText::new("2.0.0"),
        pid: 42,
        state: SafeText::new("running"),
        endpoint: SafeText::new("/run/ownmesh.sock"),
        uptime_secs: 10,
    }
}

pub(super) fn baseline() -> SettingsBaseline {
    SettingsBaseline {
        lang: Lang::EnUs,
        preset: AccessPreset::Recommended,
        custom_rules: 2,
        delegate_remote_mcp: true,
    }
}

pub(super) fn snapshot(server: bool, account: bool, device: bool) -> LocalSnapshot {
    LocalSnapshot {
        server_url: server.then(|| "https://mesh.example.test".to_owned()),
        account_present: account,
        device_id: device.then(|| SafeText::new("dev_local")),
        service_installed: true,
        settings: Ok(baseline()),
    }
}

pub(super) fn approval(id: &str, status: ApprovalStatus) -> ApprovalRow {
    ApprovalRow {
        id: SafeText::new(id),
        exact_id: crate::worker::parse::is_plain_token(id).then(|| id.to_owned()),
        capability: SafeText::new("fs.read"),
        status,
        state: SafeText::new("pending"),
        reason: SafeText::default(),
        created_at: None,
        decided_at: None,
        expires_at: None,
        requester: SafeText::default(),
        rule: None,
    }
}

pub(super) fn find(fx: &[Effect], pick: impl Fn(&Effect) -> Option<ReqId>) -> ReqId {
    fx.iter().find_map(pick).expect("expected effect")
}

/// Start, load local state, and connect the Agent. Returns list effects.
pub(super) fn connected(local: LocalSnapshot) -> (AppState, Vec<Effect>) {
    let mut state = fresh();
    let fx = init(&mut state);
    let local_req = find(&fx, |e| match e {
        Effect::LoadLocal(r) => Some(*r),
        _ => None,
    });
    let agent_req = find(&fx, |e| match e {
        Effect::FetchAgent { req, .. } => Some(*req),
        _ => None,
    });
    reduce(
        &mut state,
        Action::Loaded(Loaded::Local(local_req, Ok(local))),
    );
    state.overlay = None;
    let fx = reduce(
        &mut state,
        Action::Loaded(Loaded::Agent(agent_req, Ok(daemon()))),
    );
    (state, fx)
}

pub(super) fn with_approvals(rows: Vec<ApprovalRow>) -> AppState {
    let (mut state, fx) = connected(snapshot(true, true, true));
    let req = find(&fx, |e| match e {
        Effect::FetchApprovals(r) => Some(*r),
        _ => None,
    });
    reduce(&mut state, Action::Loaded(Loaded::Approvals(req, Ok(rows))));
    state.view = View::Approvals;
    state
}

#[test]
fn init_reads_local_state_and_probes_the_agent() {
    let mut state = fresh();
    let fx = init(&mut state);
    assert!(matches!(fx[0], Effect::LoadLocal(_)));
    assert!(matches!(fx[1], Effect::FetchAgent { delay_ms: 0, .. }));
    assert_eq!(state.agent_link(), AgentLink::Checking);
}

#[test]
fn agent_ok_loads_every_ipc_list_and_stale_replies_are_dropped() {
    let mut state = fresh();
    let fx = init(&mut state);
    let agent_req = find(&fx, |e| match e {
        Effect::FetchAgent { req, .. } => Some(*req),
        _ => None,
    });
    let unknown_req = ReqId(agent_req.0 + 100);
    let dropped = reduce(
        &mut state,
        Action::Loaded(Loaded::Agent(unknown_req, Ok(daemon()))),
    );
    assert!(
        dropped.is_empty(),
        "a reply to an unknown request changes nothing"
    );
    assert_eq!(state.agent_link(), AgentLink::Checking);
    let fx = reduce(
        &mut state,
        Action::Loaded(Loaded::Agent(agent_req, Ok(daemon()))),
    );
    assert_eq!(state.agent_link(), AgentLink::Connected);
    for wanted in [
        "FetchApprovals",
        "FetchSessions",
        "FetchWorkspaces",
        "FetchTransfers",
    ] {
        assert!(
            fx.iter().any(|e| format!("{e:?}").starts_with(wanted)),
            "{wanted}: {fx:?}"
        );
    }
}

#[test]
fn disconnected_agent_is_unknown_never_an_empty_list() {
    let mut state = fresh();
    let fx = init(&mut state);
    let agent_req = find(&fx, |e| match e {
        Effect::FetchAgent { req, .. } => Some(*req),
        _ => None,
    });
    let offline = Fault::new(FaultKind::AgentOffline, "connect: No such file");
    reduce(
        &mut state,
        Action::Loaded(Loaded::Agent(agent_req, Err(offline))),
    );
    assert_eq!(state.agent_link(), AgentLink::Offline);
    assert_eq!(
        state.pending_count(),
        None,
        "unknown queue is not zero pending"
    );
    for known in [
        state.approvals.known_len(),
        state.sessions.known_len(),
        state.workspaces.known_len(),
        state.transfers.known_len(),
    ] {
        assert_eq!(known, None);
    }
    assert_eq!(
        state.approvals.slot.fault().map(|f| f.kind),
        Some(FaultKind::AgentOffline)
    );
}

#[test]
fn list_error_keeps_the_previous_snapshot() {
    let mut state = with_approvals(vec![
        approval("apr_1", ApprovalStatus::Pending),
        approval("apr_2", ApprovalStatus::Approved),
    ]);
    let fx = reduce(&mut state, ch('r'));
    let req = find(&fx, |e| match e {
        Effect::FetchApprovals(r) => Some(*r),
        _ => None,
    });
    assert_eq!(state.approvals.slot.data().map(|l| l.list.len()), Some(2));
    let fault = Fault::new(FaultKind::Other, "boom");
    reduce(
        &mut state,
        Action::Loaded(Loaded::Approvals(req, Err(fault))),
    );
    assert_eq!(state.approvals.slot.data().map(|l| l.list.len()), Some(2));
    assert!(state.approvals.slot.is_stale());
    assert_eq!(
        state.pending_count(),
        None,
        "stale data is not a fresh count"
    );
}

#[test]
fn ctrl_c_quits_from_every_view_and_overlay() {
    for view in View::ALL {
        let mut state = fresh();
        state.view = view;
        reduce(&mut state, ctrl('c'));
        assert!(state.quit, "{view:?}");
    }
    let overlays = [
        Overlay::Help,
        Overlay::Connector,
        Overlay::Palette(crate::state::PaletteState::default()),
        Overlay::Wizard(crate::state::WizardState::new(
            Lang::EnUs,
            AccessPreset::Recommended,
            None,
        )),
    ];
    for overlay in overlays {
        let mut state = fresh();
        state.overlay = Some(overlay.clone());
        reduce(&mut state, ctrl('c'));
        assert!(state.quit, "{overlay:?}");
    }
    let mut state = fresh();
    reduce(&mut state, ch('c'));
    assert!(!state.quit, "plain c must not quit");
}

#[test]
fn approve_hands_the_exact_id_to_the_cli_after_confirmation() {
    let mut state = with_approvals(vec![approval("apr_1", ApprovalStatus::Pending)]);
    assert!(reduce(&mut state, ch('a')).is_empty());
    assert!(matches!(state.overlay, Some(Overlay::Confirm(_))));
    let fx = reduce(&mut state, key(KeyCode::Enter));
    assert_eq!(
        fx,
        vec![Effect::Suspend(SuspendJob::Decide {
            decision: Decision::Approve,
            exact_id: "apr_1".into(),
        })]
    );
    assert!(state.overlay.is_none());
}

#[test]
fn esc_cancels_confirmation_without_side_effects() {
    let mut state = with_approvals(vec![approval("apr_1", ApprovalStatus::Pending)]);
    reduce(&mut state, ch('d'));
    let fx = reduce(&mut state, key(KeyCode::Esc));
    assert!(fx.is_empty());
    assert!(state.overlay.is_none());
}

#[test]
fn decided_or_unsafe_approvals_are_never_delegated() {
    let mut state = with_approvals(vec![approval("apr_1", ApprovalStatus::Approved)]);
    reduce(&mut state, ch('a'));
    assert!(state.overlay.is_none());
    assert_eq!(
        state.toast.as_ref().map(|t| t.msg),
        Some(Msg::ApprovalsAlreadyDecided)
    );
    let mut state = with_approvals(vec![approval("apr=evil", ApprovalStatus::Pending)]);
    reduce(&mut state, ch('a'));
    assert!(state.overlay.is_none());
    assert_eq!(
        state.toast.as_ref().map(|t| t.msg),
        Some(Msg::ApprovalsIdUnsafe)
    );
}

#[test]
fn palette_deny_targets_the_selected_request() {
    let mut state = with_approvals(vec![
        approval("approval-1", ApprovalStatus::Pending),
        approval("approval-2", ApprovalStatus::Pending),
    ]);
    reduce(&mut state, key(KeyCode::Down));
    state.view = View::Overview;
    reduce(&mut state, ctrl('k'));
    for c in "deny".chars() {
        reduce(&mut state, ch(c));
    }
    reduce(&mut state, key(KeyCode::Enter));
    assert_eq!(state.view, View::Approvals);
    let fx = reduce(&mut state, key(KeyCode::Enter));
    assert_eq!(
        fx,
        vec![Effect::Suspend(SuspendJob::Decide {
            decision: Decision::Deny,
            exact_id: "approval-2".into(),
        })]
    );
}

#[test]
fn decision_outcome_refreshes_the_queue() {
    let mut state = with_approvals(vec![approval("apr_1", ApprovalStatus::Pending)]);
    let fx = reduce(
        &mut state,
        Action::Suspended(SuspendOutcome::Decision(DecisionOutcome::TimedOut)),
    );
    assert!(fx.iter().any(|e| matches!(e, Effect::FetchApprovals(_))));
    assert_eq!(
        state.toast.as_ref().map(|t| t.msg),
        Some(Msg::ApprovalsTimedOut)
    );
}

#[test]
fn list_navigation_clamps_and_views_keep_their_own_cursor() {
    let (mut state, fx) = connected(snapshot(true, true, true));
    let req = find(&fx, |e| match e {
        Effect::FetchSessions(r) => Some(*r),
        _ => None,
    });
    let session = |id: &str| SessionRow {
        id: SafeText::new(id),
        kind: SafeText::new("pty"),
        state: SafeText::new("running"),
        title: SafeText::default(),
        size: None,
        cwd: None,
        workspace: None,
        host_pid: None,
    };
    let rows = vec![session("s1"), session("s2"), session("s3")];
    reduce(&mut state, Action::Loaded(Loaded::Sessions(req, Ok(rows))));
    reduce(&mut state, ch('5'));
    assert_eq!(state.view, View::Sessions);
    for _ in 0..10 {
        reduce(&mut state, ch('j'));
    }
    assert_eq!(state.sessions.selected().map(|s| s.id.as_str()), Some("s3"));
    reduce(&mut state, ch('2'));
    reduce(&mut state, ch('5'));
    assert_eq!(
        state.sessions.selected().map(|s| s.id.as_str()),
        Some("s3"),
        "each view keeps its own cursor across switches"
    );
    for _ in 0..10 {
        reduce(&mut state, ch('k'));
    }
    assert_eq!(state.sessions.selected().map(|s| s.id.as_str()), Some("s1"));
}

#[test]
fn enter_drills_down_and_esc_backs_out() {
    let mut state = with_approvals(vec![approval("apr_1", ApprovalStatus::Pending)]);
    reduce(&mut state, key(KeyCode::Enter));
    assert_eq!(state.approvals.focus, Pane::Detail);
    reduce(&mut state, key(KeyCode::Esc));
    assert_eq!(state.approvals.focus, Pane::Master);
    reduce(&mut state, key(KeyCode::Esc));
    assert_eq!(state.view, View::Overview);
}

#[test]
fn brackets_cycle_every_view() {
    let mut state = fresh();
    reduce(&mut state, ch('['));
    assert_eq!(state.view, View::Passkeys);
    reduce(&mut state, ch(']'));
    assert_eq!(state.view, View::Overview);
}

#[test]
fn devices_never_touch_the_network_without_server_and_login() {
    let (mut state, _) = connected(snapshot(false, false, false));
    state.view = View::Devices;
    let fx = reduce(&mut state, ch('r'));
    assert!(fx.iter().all(|e| !matches!(e, Effect::FetchDevices(_))));
    assert_eq!(
        state.devices.slot.fault().map(|f| f.kind),
        Some(FaultKind::NotConfigured)
    );
    let (mut state, _) = connected(snapshot(true, true, true));
    let fx = reduce(&mut state, ch('3'));
    assert!(fx.is_empty(), "visiting Devices alone never fetches");
    let fx = reduce(&mut state, ch('r'));
    assert!(fx.iter().any(|e| matches!(e, Effect::FetchDevices(_))));
}

#[test]
fn ticks_expire_toasts() {
    let mut state = fresh();
    state.notify(Msg::SettingsSaved, crate::state::ToastTone::Success, None);
    assert!(state.needs_tick());
    for _ in 0..crate::state::TOAST_TICKS {
        reduce(&mut state, Action::Tick);
    }
    assert!(state.toast.is_none());
}

#[test]
fn a_dead_agent_is_never_shown_connected_while_retrying() {
    let (mut state, _) = connected(snapshot(true, true, true));
    let fx = reduce(&mut state, Action::RefreshDue);
    let req = find(&fx, |e| match e {
        Effect::FetchAgent { req, .. } => Some(*req),
        _ => None,
    });
    assert_eq!(
        state.agent_link(),
        AgentLink::Connected,
        "re-checking a live Agent"
    );
    let offline = Fault::bare(FaultKind::AgentOffline);
    reduce(&mut state, Action::Loaded(Loaded::Agent(req, Err(offline))));
    assert_eq!(state.agent_link(), AgentLink::Offline);
    reduce(&mut state, Action::RefreshDue);
    assert!(state.agent.is_loading());
    assert_eq!(
        state.agent_link(),
        AgentLink::Offline,
        "a retry must not look connected"
    );
    assert!(state.agent.current().is_none());
}

#[test]
fn offline_or_stale_approvals_never_open_confirm_dialog() {
    // Connected Agent but stale approvals list.
    let mut state = with_approvals(vec![approval("apr_1", ApprovalStatus::Pending)]);
    state
        .approvals
        .slot
        .fail_now(Fault::new(FaultKind::Other, "timeout"));
    assert!(state.approvals.slot.is_stale());
    assert!(reduce(&mut state, ch('a')).is_empty());
    assert!(state.overlay.is_none());
    assert_eq!(state.toast.as_ref().map(|t| t.msg), Some(Msg::StateStale));

    // Offline Agent with previously loaded pending row.
    let mut state = with_approvals(vec![approval("apr_1", ApprovalStatus::Pending)]);
    state.agent.fail_now(Fault::bare(FaultKind::AgentOffline));
    assert!(reduce(&mut state, ch('a')).is_empty());
    assert!(state.overlay.is_none());
    assert_eq!(
        state.toast.as_ref().map(|t| t.msg),
        Some(Msg::BlockAgentOffline)
    );
}
