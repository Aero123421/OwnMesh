//! Key handling outside overlays: global keys, tabs, list navigation.

use super::{
    agent_repair_request, begin_setup, open_wizard, overlay, refresh_view, switch_view, wizard,
};
use crate::effect::{Effect, SuspendJob};
use crate::i18n::{Lang, Msg};
use crate::model::ApprovalStatus;
use crate::state::wizard::{cycle, PRESET_CHOICES};
use crate::state::{
    AppState, ConfirmDecision, Decision, Overlay, OverviewAction, PaletteState, Pane, SettingsRow,
    ToastTone, View,
};
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ownmesh_policy::AccessPreset;

pub(super) fn is_ctrl(key: &KeyEvent, ch: char) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(key.code, KeyCode::Char(c) if c.eq_ignore_ascii_case(&ch))
}

pub(super) fn on_key(state: &mut AppState, key: KeyEvent, fx: &mut Vec<Effect>) {
    if key.kind == KeyEventKind::Release {
        return;
    }
    // Raw mode turns Ctrl+C into a key event, so it must quit from every
    // view, overlay, palette, and wizard step (#136).
    if is_ctrl(&key, 'c') {
        state.quit = true;
        return;
    }
    if let Some(current) = state.overlay.take() {
        let next = overlay::on_key(state, current, key, fx);
        if state.overlay.is_none() {
            state.overlay = next;
        }
        return;
    }
    if is_ctrl(&key, 'k') {
        state.overlay = Some(Overlay::Palette(PaletteState::default()));
        return;
    }
    if key.modifiers.contains(KeyModifiers::CONTROL) {
        return;
    }
    match key.code {
        KeyCode::Char('q') => state.quit = true,
        KeyCode::Char('?') | KeyCode::F(1) => state.overlay = Some(Overlay::Help),
        KeyCode::Char(':' | '/') => {
            state.overlay = Some(Overlay::Palette(PaletteState::default()));
        }
        KeyCode::Char('w') => open_wizard(state),
        KeyCode::Char('[') | KeyCode::BackTab => switch_view(state, state.view.step(false), fx),
        KeyCode::Char(']') | KeyCode::Tab => switch_view(state, state.view.step(true), fx),
        KeyCode::Char(digit @ '0'..='9') => {
            if let Some(view) = View::from_digit(digit) {
                switch_view(state, view, fx);
            }
        }
        KeyCode::Char('r') => refresh_view(state, fx),
        _ => view_key(state, key, fx),
    }
}

pub(super) fn on_paste(state: &mut AppState, text: &str) {
    if let Some(Overlay::Wizard(wizard)) = &mut state.overlay {
        wizard::on_paste(wizard, text);
    }
}

fn view_key(state: &mut AppState, key: KeyEvent, fx: &mut Vec<Effect>) {
    match state.view {
        View::Overview => overview_key(state, key, fx),
        View::Settings => settings_key(state, key, fx),
        view => {
            if view == View::Approvals {
                match key.code {
                    KeyCode::Char('a') => return queue_decision(state, Decision::Approve),
                    KeyCode::Char('d') => return queue_decision(state, Decision::Deny),
                    _ => {}
                }
            }
            list_key(state, view, key, fx);
        }
    }
}

fn list_key(state: &mut AppState, view: View, key: KeyEvent, fx: &mut Vec<Effect>) {
    let Some(list) = state.list_mut(view) else {
        if key.code == KeyCode::Esc {
            switch_view(state, View::Overview, fx);
        }
        return;
    };
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => list.move_cursor(-1),
        KeyCode::Down | KeyCode::Char('j') => list.move_cursor(1),
        KeyCode::PageUp => list.move_cursor(-10),
        KeyCode::PageDown => list.move_cursor(10),
        KeyCode::Home | KeyCode::Char('g') => list.move_cursor(isize::MIN),
        KeyCode::End | KeyCode::Char('G') => list.move_cursor(isize::MAX),
        KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
            if list.has_selection() {
                *list.focus_mut() = Pane::Detail;
            }
        }
        KeyCode::Left | KeyCode::Char('h') => *list.focus_mut() = Pane::Master,
        KeyCode::Esc => {
            if *list.focus_mut() == Pane::Detail {
                *list.focus_mut() = Pane::Master;
            } else {
                switch_view(state, View::Overview, fx);
            }
        }
        _ => {}
    }
}

fn overview_key(state: &mut AppState, key: KeyEvent, fx: &mut Vec<Effect>) {
    let actions = state.overview_actions();
    let len = actions.len();
    let cursor = state.dashboard.cursor.min(len.saturating_sub(1));
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => state.dashboard.cursor = (cursor + len - 1) % len,
        KeyCode::Down | KeyCode::Char('j') => state.dashboard.cursor = (cursor + 1) % len,
        KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
            if let Some(action) = actions.get(cursor) {
                run_overview_action(state, *action, fx);
            }
        }
        _ => {}
    }
}

pub(super) fn run_overview_action(
    state: &mut AppState,
    action: OverviewAction,
    fx: &mut Vec<Effect>,
) {
    match action {
        OverviewAction::Setup => open_wizard(state),
        OverviewAction::RepairAgent => {
            let request = agent_repair_request(state);
            begin_setup(state, request, fx);
        }
        OverviewAction::Approvals => switch_view(state, View::Approvals, fx),
        OverviewAction::Connector => state.overlay = Some(Overlay::Connector),
        OverviewAction::Reauthenticate => fx.push(Effect::Suspend(SuspendJob::Reauthenticate)),
        OverviewAction::Diagnostics => switch_view(state, View::Diagnostics, fx),
    }
}

/// Open the confirmation for the selected approval, or explain why not.
pub(super) fn queue_decision(state: &mut AppState, decision: Decision) {
    if !state.can_decide() {
        let msg = if state.agent_link() == crate::state::AgentLink::Connected {
            Msg::StateStale
        } else {
            Msg::BlockAgentOffline
        };
        state.notify(msg, ToastTone::Warning, None);
        return;
    }
    let Some(row) = state.approvals.selected() else {
        state.notify(Msg::NoSelection, ToastTone::Warning, None);
        return;
    };
    if row.status != ApprovalStatus::Pending {
        state.notify(Msg::ApprovalsAlreadyDecided, ToastTone::Warning, None);
        return;
    }
    let Some(exact_id) = row.exact_id.clone() else {
        state.notify(Msg::ApprovalsIdUnsafe, ToastTone::Error, None);
        return;
    };
    let capability = row.capability.clone();
    state.overlay = Some(Overlay::Confirm(ConfirmDecision {
        decision,
        exact_id,
        capability,
    }));
}

fn settings_key(state: &mut AppState, key: KeyEvent, fx: &mut Vec<Effect>) {
    let rows = SettingsRow::ALL.len();
    let row = SettingsRow::ALL[state.settings.cursor.min(rows - 1)];
    let forward = !matches!(key.code, KeyCode::Left | KeyCode::Char('h'));
    match key.code {
        KeyCode::Up | KeyCode::Char('k') => {
            state.settings.cursor = state.settings.cursor.saturating_sub(1);
        }
        KeyCode::Down | KeyCode::Char('j') => {
            state.settings.cursor = (state.settings.cursor + 1).min(rows - 1);
        }
        KeyCode::Char('s') => save_settings(state, fx),
        KeyCode::Esc => switch_view(state, View::Overview, fx),
        KeyCode::Enter | KeyCode::Char(' ' | 'l' | 'h') | KeyCode::Right | KeyCode::Left => {
            match row {
                SettingsRow::Language => {
                    let index = Lang::ALL.iter().position(|l| *l == state.lang).unwrap_or(0);
                    state.lang = cycle(&Lang::ALL, index, forward);
                    state.settings.error = None;
                }
                SettingsRow::Preset => cycle_settings_preset(state, forward),
                SettingsRow::Save => {
                    if matches!(key.code, KeyCode::Enter | KeyCode::Char(' ')) {
                        save_settings(state, fx);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Built-in presets plus the saved one when it is not built in (Custom).
fn preset_ring(saved: AccessPreset) -> Vec<AccessPreset> {
    let mut ring = PRESET_CHOICES.to_vec();
    if !ring.contains(&saved) {
        ring.insert(0, saved);
    }
    ring
}

fn cycle_settings_preset(state: &mut AppState, forward: bool) {
    let Some(baseline) = state.baseline() else {
        state.notify(Msg::SettingsUnreadable, ToastTone::Error, None);
        return;
    };
    let ring = preset_ring(baseline.preset);
    let current = state.effective_preset().unwrap_or(baseline.preset);
    let index = ring.iter().position(|p| *p == current).unwrap_or(0);
    let next = cycle(&ring, index, forward);
    state.settings.preset = (next != baseline.preset).then_some(next);
    state.settings.error = None;
}

/// Persist the draft; refuses honestly instead of claiming success.
pub(super) fn save_settings(state: &mut AppState, fx: &mut Vec<Effect>) {
    let Some(baseline) = state.baseline() else {
        state.notify(Msg::SettingsUnreadable, ToastTone::Error, None);
        return;
    };
    if state.settings.saving.is_some() {
        return;
    }
    if !state.settings_dirty() {
        state.notify(Msg::SettingsNoChanges, ToastTone::Warning, None);
        return;
    }
    let preset = state.settings.preset.filter(|p| *p != baseline.preset);
    if preset == Some(AccessPreset::FullAccess) && baseline.custom_rules > 0 {
        state.notify(Msg::SettingsFullAccessRules, ToastTone::Error, None);
        return;
    }
    if preset == Some(AccessPreset::Custom) {
        state.notify(Msg::SettingsCustomLocked, ToastTone::Error, None);
        return;
    }
    let req = state.issue();
    state.settings.saving = Some(req);
    state.settings.error = None;
    fx.push(Effect::SaveSettings {
        req,
        lang: state.lang,
        preset,
    });
}
