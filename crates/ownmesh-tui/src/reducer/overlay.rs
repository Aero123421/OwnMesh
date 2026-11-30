//! Overlay key handling. Each handler consumes the overlay and returns the
//! one that should remain (`None` closes it).

use super::keys::{is_ctrl, queue_decision};
use super::{new_wizard, refresh_view, switch_view, wizard};
use crate::effect::{Effect, SuspendJob};
use crate::palette::{self, Command};
use crate::state::{AppState, ConfirmDecision, CustodyState, Overlay, PaletteState, View};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

pub(super) fn on_key(
    state: &mut AppState,
    current: Overlay,
    key: KeyEvent,
    fx: &mut Vec<Effect>,
) -> Option<Overlay> {
    match current {
        Overlay::Help | Overlay::Connector => {
            if is_ctrl(&key, 'k') {
                return Some(Overlay::Palette(PaletteState::default()));
            }
            let closes = matches!(
                key.code,
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q' | '?') | KeyCode::F(1)
            );
            (!closes).then_some(current)
        }
        Overlay::Palette(palette) => palette_key(state, palette, key, fx),
        Overlay::Confirm(confirm) => confirm_key(confirm, key, fx),
        Overlay::Custody(custody) => custody_key(state, custody, key, fx),
        Overlay::Wizard(wizard) => wizard::on_key(state, wizard, key, fx),
    }
}

fn palette_key(
    state: &mut AppState,
    mut palette: PaletteState,
    key: KeyEvent,
    fx: &mut Vec<Effect>,
) -> Option<Overlay> {
    let matches = palette::filter(state.lang, &palette.query);
    match key.code {
        KeyCode::Esc => return None,
        KeyCode::Enter => {
            let command = matches.get(palette.cursor.min(matches.len().saturating_sub(1)));
            return command.and_then(|command| run_command(state, *command, fx));
        }
        KeyCode::Up => {
            let n = matches.len().max(1);
            palette.cursor = (palette.cursor + n - 1) % n;
        }
        KeyCode::Down => palette.cursor = (palette.cursor + 1) % matches.len().max(1),
        KeyCode::Backspace => {
            palette.query.pop();
            palette.cursor = 0;
        }
        KeyCode::Char(ch) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
            if !ch.is_control() && palette.query.chars().count() < 64 {
                palette.query.push(ch);
            }
            palette.cursor = 0;
        }
        _ => {}
    }
    Some(Overlay::Palette(palette))
}

/// Run a palette command; returns the overlay it opens, if any.
pub(super) fn run_command(
    state: &mut AppState,
    command: Command,
    fx: &mut Vec<Effect>,
) -> Option<Overlay> {
    match command {
        Command::Goto(view) => switch_view(state, view, fx),
        Command::Refresh => refresh_view(state, fx),
        Command::Approve | Command::Deny => {
            switch_view(state, View::Approvals, fx);
            let decision = if command == Command::Approve {
                crate::state::Decision::Approve
            } else {
                crate::state::Decision::Deny
            };
            queue_decision(state, decision);
            return state.overlay.take();
        }
        Command::Reauthenticate => fx.push(Effect::Suspend(SuspendJob::Reauthenticate)),
        Command::Connector => return Some(Overlay::Connector),
        Command::Wizard => return Some(Overlay::Wizard(new_wizard(state))),
        Command::Help => return Some(Overlay::Help),
        Command::Quit => state.quit = true,
    }
    None
}

fn confirm_key(confirm: ConfirmDecision, key: KeyEvent, fx: &mut Vec<Effect>) -> Option<Overlay> {
    match key.code {
        KeyCode::Enter | KeyCode::Char('y') => {
            fx.push(Effect::Suspend(SuspendJob::Decide {
                decision: confirm.decision,
                exact_id: confirm.exact_id,
            }));
            None
        }
        KeyCode::Esc | KeyCode::Char('n' | 'q') => None,
        _ => Some(Overlay::Confirm(confirm)),
    }
}

fn custody_key(
    state: &mut AppState,
    mut custody: CustodyState,
    key: KeyEvent,
    fx: &mut Vec<Effect>,
) -> Option<Overlay> {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => {
            state.pending_setup = None;
            None
        }
        KeyCode::Enter if custody.prompt.can_repair() && custody.repairing.is_none() => {
            let req = state.issue();
            custody.repairing = Some(req);
            custody.error = None;
            fx.push(Effect::RepairCustody(req));
            Some(Overlay::Custody(custody))
        }
        _ => Some(Overlay::Custody(custody)),
    }
}
