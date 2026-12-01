//! Reducer tests for setup, custody, re-authentication, and settings flows.

use super::tests::{approval, ch, connected, daemon, find, fresh, key, snapshot};
use super::{init, reduce};
use crate::action::{Action, Loaded, SuspendOutcome};
use crate::effect::{Effect, SuspendJob};
use crate::i18n::{Lang, Msg};
use crate::model::{ApprovalStatus, CustodyFinding};
use crate::sanitize::SafeText;
use crate::state::wizard::Identity;
use crate::state::{
    AppState, Overlay, OverviewAction, SetupOutcome, StartOptions, View, WizardStep,
};
use crossterm::event::KeyCode;
use ownmesh_policy::AccessPreset;

#[test]
fn onboarding_opens_the_wizard_once_and_cli_language_wins() {
    let mut state = AppState::new(StartOptions {
        lang: Some(Lang::RuRu),
        ..StartOptions::default()
    });
    let fx = init(&mut state);
    let req = find(&fx, |e| match e {
        Effect::LoadLocal(r) => Some(*r),
        _ => None,
    });
    reduce(
        &mut state,
        Action::Loaded(Loaded::Local(req, Ok(snapshot(false, false, false)))),
    );
    assert!(matches!(state.overlay, Some(Overlay::Wizard(_))));
    assert_eq!(state.lang, Lang::RuRu, "--lang beats config.lang");
    state.overlay = None;
    let fx = reduce(&mut state, ch('r'));
    let req = find(&fx, |e| match e {
        Effect::LoadLocal(r) => Some(*r),
        _ => None,
    });
    reduce(
        &mut state,
        Action::Loaded(Loaded::Local(req, Ok(snapshot(false, false, false)))),
    );
    assert!(
        state.overlay.is_none(),
        "the wizard never reopens on its own"
    );
}

#[test]
fn failed_or_cancelled_setup_is_never_reported_complete() {
    for outcome in [
        SetupOutcome::Failed(SafeText::new("ownmesh login failed")),
        SetupOutcome::Cancelled,
        SetupOutcome::AgentUnavailable(SafeText::new("ownmesh service start failed")),
    ] {
        let mut state = fresh();
        reduce(
            &mut state,
            Action::Suspended(SuspendOutcome::Setup(outcome.clone())),
        );
        let Some(Overlay::Wizard(wizard)) = &state.overlay else {
            panic!("wizard result page expected");
        };
        assert_eq!(wizard.step, WizardStep::Done);
        assert_eq!(wizard.outcome.as_ref(), Some(&outcome));
        assert_eq!(
            state.agent_wait, 0,
            "only a completed setup waits for the Agent"
        );
    }
}

#[test]
fn wizard_esc_steps_back_then_closes() {
    let mut state = fresh();
    reduce(&mut state, ch('w'));
    reduce(&mut state, key(KeyCode::Enter));
    let step = |s: &AppState| match &s.overlay {
        Some(Overlay::Wizard(w)) => Some(w.step),
        _ => None,
    };
    assert_eq!(step(&state), Some(WizardStep::Server));
    reduce(&mut state, key(KeyCode::Esc));
    assert_eq!(step(&state), Some(WizardStep::Welcome));
    reduce(&mut state, key(KeyCode::Esc));
    assert!(state.overlay.is_none());
}

#[test]
fn repair_agent_inspects_custody_before_running_anything() {
    let mut local = snapshot(true, true, true);
    local.service_installed = false;
    let (mut state, _) = connected(local);
    let index = state
        .overview_actions()
        .iter()
        .position(|a| *a == OverviewAction::RepairAgent)
        .expect("repair action");
    state.dashboard.cursor = index;
    let fx = reduce(&mut state, key(KeyCode::Enter));
    let req = find(&fx, |e| match e {
        Effect::InspectCustody(r) => Some(*r),
        _ => None,
    });
    let finding = CustodyFinding {
        layout: SafeText::new("state"),
        path: SafeText::new("/home/u"),
        mode: 0o775,
        uid: 1000,
        owned_replaceable: false,
        remediation: SafeText::new("ask the owner"),
    };
    let fx = reduce(
        &mut state,
        Action::Loaded(Loaded::Custody(req, Ok(vec![finding]))),
    );
    assert!(
        fx.is_empty(),
        "blocked custody must not start setup: {fx:?}"
    );
    assert!(matches!(state.overlay, Some(Overlay::Custody(_))));
    let fx = reduce(&mut state, key(KeyCode::Enter));
    assert!(fx.is_empty(), "unowned paths offer no chmod");
    reduce(&mut state, key(KeyCode::Esc));
    assert!(state.overlay.is_none() && state.pending_setup.is_none());
}

#[test]
fn clean_custody_hands_the_install_request_to_the_cli() {
    let mut local = snapshot(true, true, true);
    local.service_installed = false;
    let (mut state, _) = connected(local);
    state.dashboard.cursor = 0;
    let fx = reduce(&mut state, key(KeyCode::Enter));
    let req = find(&fx, |e| match e {
        Effect::InspectCustody(r) => Some(*r),
        _ => None,
    });
    let fx = reduce(
        &mut state,
        Action::Loaded(Loaded::Custody(req, Ok(Vec::new()))),
    );
    let [Effect::Suspend(SuspendJob::Setup(request))] = fx.as_slice() else {
        panic!("expected setup suspend: {fx:?}");
    };
    assert!(request.install_agent);
    assert_eq!(request.identity, Identity::Keep);
}

#[test]
fn waiting_approvals_lead_the_overview_unless_a_fix_comes_first() {
    for service_installed in [true, false] {
        let mut local = snapshot(true, true, true);
        local.service_installed = service_installed;
        let (mut state, fx) = connected(local);
        let req = find(&fx, |e| match e {
            Effect::FetchApprovals(r) => Some(*r),
            _ => None,
        });
        let rows = vec![approval("apr_1", ApprovalStatus::Pending)];
        reduce(&mut state, Action::Loaded(Loaded::Approvals(req, Ok(rows))));
        let expected = if service_installed {
            [OverviewAction::Approvals, OverviewAction::Connector]
        } else {
            [OverviewAction::RepairAgent, OverviewAction::Approvals]
        };
        assert_eq!(state.overview_actions()[..2], expected);
    }
}

#[test]
fn reauthenticate_is_always_offered_for_a_recorded_login() {
    let (mut state, _) = connected(snapshot(true, true, true));
    let index = state
        .overview_actions()
        .iter()
        .position(|a| *a == OverviewAction::Reauthenticate)
        .expect("reauth action");
    state.dashboard.cursor = index;
    let fx = reduce(&mut state, key(KeyCode::Enter));
    assert_eq!(fx, vec![Effect::Suspend(SuspendJob::Reauthenticate)]);
}

#[test]
fn settings_save_sends_only_explicit_changes_and_reports_failure() {
    let (mut state, _) = connected(snapshot(true, true, true));
    reduce(&mut state, ch('9'));
    assert_eq!(state.view, View::Settings);
    reduce(&mut state, ch('s'));
    assert_eq!(
        state.toast.as_ref().map(|t| t.msg),
        Some(Msg::SettingsNoChanges)
    );
    reduce(&mut state, key(KeyCode::Down));
    reduce(&mut state, key(KeyCode::Enter));
    assert_eq!(state.settings.preset, Some(AccessPreset::Developer));
    let fx = reduce(&mut state, ch('s'));
    let [Effect::SaveSettings { req, lang, preset }] = fx.as_slice() else {
        panic!("expected one save: {fx:?}");
    };
    assert_eq!(
        (*lang, *preset),
        (Lang::EnUs, Some(AccessPreset::Developer))
    );
    let failure = SafeText::new("disk full");
    reduce(
        &mut state,
        Action::Loaded(Loaded::SettingsSaved(*req, Err(failure))),
    );
    assert_eq!(
        state.toast.as_ref().map(|t| t.msg),
        Some(Msg::SettingsNotSaved)
    );
    assert!(state.settings_dirty(), "a failed save keeps the draft");
}

#[test]
fn full_access_with_custom_rules_is_refused_before_any_io() {
    let (mut state, _) = connected(snapshot(true, true, true));
    reduce(&mut state, ch('9'));
    reduce(&mut state, key(KeyCode::Down));
    while state.effective_preset() != Some(AccessPreset::FullAccess) {
        reduce(&mut state, key(KeyCode::Enter));
    }
    let fx = reduce(&mut state, ch('s'));
    assert!(fx.is_empty());
    assert_eq!(
        state.toast.as_ref().map(|t| t.msg),
        Some(Msg::SettingsFullAccessRules)
    );
}

#[test]
fn setup_success_waits_for_a_post_setup_agent_answer() {
    let (mut state, _) = connected(snapshot(true, true, true));
    let fx = reduce(&mut state, Action::RefreshDue);
    let before = find(&fx, |e| match e {
        Effect::FetchAgent { req, .. } => Some(*req),
        _ => None,
    });
    let outcome = SuspendOutcome::Setup(SetupOutcome::Complete);
    let fx = reduce(&mut state, Action::Suspended(outcome));
    let after = find(&fx, |e| match e {
        Effect::FetchAgent { req, .. } => Some(*req),
        _ => None,
    });
    assert_ne!(before, after, "setup restarts the Agent probe");
    assert!(state.agent_wait > 0);
    reduce(
        &mut state,
        Action::Loaded(Loaded::Agent(before, Ok(daemon()))),
    );
    assert!(
        state.agent_wait > 0,
        "a pre-setup reply never vouches for setup"
    );
    reduce(
        &mut state,
        Action::Loaded(Loaded::Agent(after, Ok(daemon()))),
    );
    assert_eq!(state.agent_wait, 0);
}
