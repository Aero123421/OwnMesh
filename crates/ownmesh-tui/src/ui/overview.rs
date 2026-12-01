//! Overview: a status hero, the readiness checklist, and quick actions;
//! from 110 terminal columns (108-column body) the side column adds counts
//! and live context.

use super::overview_side::side_blocks;
use crate::i18n::{t, Msg};
use crate::state::{AgentLink, AppState, OverviewAction};
use crate::theme::ColorMode;
use crate::widgets::{divider, layout, render_rows, window, Badge, Block, PaneLayout, Panel, Tone};
use crate::width::{display_width, pad_to_width};
use ratatui::layout::Rect;
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::Frame;

pub(super) fn action_copy(action: OverviewAction) -> (Msg, Msg) {
    match action {
        OverviewAction::Setup => (Msg::ActSetup, Msg::ActSetupDesc),
        OverviewAction::RepairAgent => (Msg::ActRepairAgent, Msg::ActRepairAgentDesc),
        OverviewAction::Approvals => (Msg::ActApprovals, Msg::ActApprovalsDesc),
        OverviewAction::Connector => (Msg::ActConnector, Msg::ActConnectorDesc),
        OverviewAction::Reauthenticate => (Msg::ActReauth, Msg::ActReauthDesc),
        OverviewAction::Diagnostics => (Msg::ActDiagnostics, Msg::ActDiagnosticsDesc),
    }
}

/// The next step the user most likely needs; drawn in the accent color.
fn is_next_step(action: OverviewAction) -> bool {
    matches!(
        action,
        OverviewAction::Setup | OverviewAction::RepairAgent | OverviewAction::Approvals
    )
}

/// The action under the cursor (the list is never empty).
pub(super) fn selected_action(state: &AppState) -> Option<OverviewAction> {
    let actions = state.overview_actions();
    actions
        .get(state.dashboard.cursor.min(actions.len().saturating_sub(1)))
        .copied()
}

fn heading(state: &AppState) -> (Msg, Tone) {
    if state.snapshot().is_none() && state.local.fault().is_some() {
        return (Msg::ReadyLocalUnreadable, Tone::Err);
    }
    match (state.needs_onboarding(), state.agent_link()) {
        (Some(true), _) => (Msg::DashFinishSetup, Tone::Warn),
        (Some(false), AgentLink::Connected)
            if state.snapshot().is_some_and(|s| s.service_installed) =>
        {
            (Msg::DashReady, Tone::Ok)
        }
        (None, _) | (_, AgentLink::Checking) => (Msg::ReadyChecking, Tone::Muted),
        _ => (Msg::DashAttention, Tone::Warn),
    }
}

/// `(label, value, tone)` per readiness row, or why local state is unknown.
fn checklist(state: &AppState) -> Result<[(Msg, Msg, Tone); 4], Option<String>> {
    let Some(local) = state.snapshot() else {
        return Err(state
            .local
            .fault()
            .map(|fault| fault.detail.as_str().to_owned()));
    };
    let pick = |ok: bool, yes: Msg, no: Msg| {
        if ok {
            (yes, Tone::Ok)
        } else {
            (no, Tone::Warn)
        }
    };
    let (server, server_tone) = pick(
        local.server_url.is_some(),
        Msg::ReadyConfigured,
        Msg::ReadyNotConfigured,
    );
    let (account, account_tone) = pick(
        local.account_present,
        Msg::ReadyLoginRecorded,
        Msg::ReadySignInRequired,
    );
    let (device, device_tone) = pick(
        local.device_id.is_some(),
        Msg::ReadyEnrolled,
        Msg::ReadyNotEnrolled,
    );
    let (agent, agent_tone) = match (state.agent_link(), local.service_installed) {
        (AgentLink::Connected, true) => (Msg::ReadyRunning, Tone::Ok),
        (AgentLink::Connected, false) => (Msg::ReadyAutostartMissing, Tone::Warn),
        (AgentLink::Checking, _) => (Msg::ReadyChecking, Tone::Muted),
        (AgentLink::Refused, _) => (Msg::ReadyRefused, Tone::Err),
        (AgentLink::Offline, false) => (Msg::ReadyNotInstalled, Tone::Warn),
        (AgentLink::Offline | AgentLink::Error, _) => (Msg::ReadyNotReachable, Tone::Err),
    };
    Ok([
        (Msg::ReadyServer, server, server_tone),
        (Msg::ReadyAccount, account, account_tone),
        (Msg::ReadyDevice, device, device_tone),
        (Msg::ReadyAgent, agent, agent_tone),
    ])
}

/// Hero, system status, and the quick-actions heading: everything above
/// the actions themselves.
fn status_blocks(state: &AppState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let (heading, tone) = heading(state);
    let mut blocks = vec![Block::Headline(tone, t(lang, heading).to_owned())];
    let checks = checklist(state);
    if let Ok(rows) = &checks {
        let passed = rows.iter().filter(|(_, _, tone)| *tone == Tone::Ok).count();
        let summary = t(lang, Msg::DashChecks)
            .replace("{n}", &passed.to_string())
            .replace("{total}", &rows.len().to_string());
        blocks.push(Block::Note(tone, summary));
    }
    blocks.push(Block::Gap);
    match checks {
        Ok(rows) => {
            blocks.push(Block::Section(t(lang, Msg::DashSystem).to_owned(), None));
            let label_cols = rows
                .iter()
                .map(|(label, _, _)| display_width(t(lang, *label)))
                .max()
                .unwrap_or(0)
                + 2;
            for (label, value, tone) in rows {
                let status = if matches!(tone, Tone::Warn | Tone::Err) {
                    Badge::new(t(lang, value), tone).span(theme)
                } else {
                    Span::styled(t(lang, value), tone.style(theme))
                };
                blocks.push(Block::Text(Line::from(vec![
                    Span::styled(tone.mark(theme), tone.style(theme)),
                    Span::raw(" "),
                    Span::styled(
                        pad_to_width(t(lang, label), label_cols, theme.glyphs.ellipsis),
                        theme.subtle,
                    ),
                    status,
                ])));
            }
            blocks.push(Block::Gap);
        }
        // The hero already says "checking" or "unreadable"; show why.
        Err(Some(detail)) => blocks.extend([Block::Inset(detail), Block::Gap]),
        Err(None) => {}
    }
    blocks.push(Block::Section(t(lang, Msg::DashActions).to_owned(), None));
    blocks
}

/// Quick actions windowed to `rows`. One pane puts each description after
/// an aligned title column; two panes give it a row of its own.
fn action_blocks(state: &AppState, rows: usize, inline: bool) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let actions = state.overview_actions();
    let cursor = state.dashboard.cursor.min(actions.len().saturating_sub(1));
    let title_cols = actions
        .iter()
        .map(|a| display_width(t(lang, action_copy(*a).0)))
        .max()
        .unwrap_or(0)
        + 3;
    let per_action = if inline { 1 } else { 2 };
    let shown = window(actions.len(), cursor, (rows / per_action).max(1));
    let mut blocks = Vec::new();
    for (action, index) in actions[shown.clone()].iter().zip(shown) {
        let (title, desc) = action_copy(*action);
        let selected = index == cursor;
        let style = if is_next_step(*action) {
            theme.accent.add_modifier(Modifier::BOLD)
        } else {
            theme.text
        };
        let hint = selected.then(|| Line::styled(theme.glyphs.enter, theme.accent));
        let desc_style = if !selected {
            theme.muted
        } else if theme.env.color == ColorMode::NoColor {
            theme.text
        } else {
            theme.subtle
        };
        let desc = Span::styled(t(lang, desc), desc_style);
        let title = t(lang, title);
        if inline {
            let title = Span::styled(
                pad_to_width(title, title_cols, theme.glyphs.ellipsis),
                style,
            );
            blocks.push(Block::Choice {
                line: Line::from(vec![title, desc]),
                selected,
                hint,
            });
        } else {
            blocks.extend([
                Block::Choice {
                    line: Line::styled(title, style),
                    selected,
                    hint,
                },
                Block::Choice {
                    line: Line::from(desc),
                    selected,
                    hint: None,
                },
            ]);
        }
    }
    blocks
}

fn draw_main(frame: &mut Frame<'_>, state: &AppState, area: Rect, inline: bool) {
    let theme = &state.theme;
    let band = Panel {
        theme,
        title: None,
        meta: None,
        focused: true,
    }
    .render(area, frame.buffer_mut());
    let width = usize::from(band.width.saturating_sub(4));
    let mut rows = layout(theme, &status_blocks(state), width);
    let room = usize::from(band.height).saturating_sub(rows.len());
    rows.extend(layout(theme, &action_blocks(state, room, inline), width));
    render_rows(frame.buffer_mut(), band, 2, &rows, theme);
}

pub(super) fn draw(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    match PaneLayout::for_area(area) {
        PaneLayout::Two { master, detail } => {
            draw_main(frame, state, master, false);
            let band = Panel {
                theme,
                title: None,
                meta: None,
                focused: false,
            }
            .render(detail, frame.buffer_mut());
            let width = usize::from(band.width.saturating_sub(4));
            let rows = layout(theme, &side_blocks(state, width), width);
            render_rows(frame.buffer_mut(), band, 2, &rows, theme);
            divider(frame.buffer_mut(), theme, master, detail);
        }
        PaneLayout::One(rect) => draw_main(frame, state, rect, true),
    }
}
