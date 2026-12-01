//! Overview: a status headline, the readiness checklist, quick actions, and
//! (from 108 columns) known counts plus the Agent's own status.

use crate::i18n::{t, Msg};
use crate::model::human_duration;
use crate::state::{AgentLink, AppState, FaultKind, OverviewAction};
use crate::widgets::{divider, render_rows, window, Block, PaneLayout, Panel, Spinner, Tone};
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

/// Headline, checklist, and a rule: everything above the actions.
fn status_blocks(state: &AppState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let (heading, tone) = heading(state);
    let mut blocks = vec![
        Block::Headline(tone, t(lang, heading).to_owned()),
        Block::Gap,
    ];
    match checklist(state) {
        Ok(rows) => {
            let label_cols = rows
                .iter()
                .map(|(label, _, _)| display_width(t(lang, *label)))
                .max()
                .unwrap_or(0)
                + 2;
            for (label, value, tone) in rows {
                let value_style = if tone == Tone::Ok {
                    theme.text
                } else {
                    tone.style(theme)
                };
                blocks.push(Block::Text(Line::from(vec![
                    Span::styled(tone.mark(theme), tone.style(theme)),
                    Span::raw(" "),
                    Span::styled(
                        pad_to_width(t(lang, label), label_cols, theme.glyphs.ellipsis),
                        theme.subtle,
                    ),
                    Span::styled(t(lang, value), value_style),
                ])));
            }
        }
        // The heading already says "checking" or "unreadable"; show why.
        Err(Some(detail)) => blocks.push(Block::Inset(detail)),
        Err(None) => {}
    }
    blocks.extend([Block::Gap, Block::Rule, Block::Gap]);
    blocks
}

/// One row per action. With `inline` the description follows the title in
/// an aligned column; otherwise the side panel describes the selection.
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
    actions[window(actions.len(), cursor, rows)]
        .iter()
        .zip(window(actions.len(), cursor, rows))
        .map(|(action, index)| {
            let (title, desc) = action_copy(*action);
            let style = if is_next_step(*action) {
                theme.accent.add_modifier(Modifier::BOLD)
            } else {
                theme.text
            };
            let mut spans = vec![Span::styled(
                pad_to_width(t(lang, title), title_cols, theme.glyphs.ellipsis),
                style,
            )];
            if inline {
                spans.push(Span::styled(t(lang, desc), theme.muted));
            }
            Block::Choice {
                line: Line::from(spans),
                selected: index == cursor,
                hint: None,
            }
        })
        .collect()
}

/// Counts are shown only when known; otherwise "unknown", never zero.
/// Tonal modes draw each count as a raised tile; flat modes lead it with a bar.
fn tiles(state: &AppState, width: usize) -> [Block; 2] {
    let theme = &state.theme;
    let lang = state.lang;
    let tiles = [
        (Msg::SumPending, state.pending_count()),
        (Msg::SumSessions, state.sessions.known_len()),
        (Msg::SumWorkspaces, state.workspaces.known_len()),
    ];
    let tile_cols = width.saturating_sub(4) / 3;
    let mut rows = [Vec::new(), Vec::new()];
    for (index, (label, count)) in tiles.into_iter().enumerate() {
        let (value, style) = match count {
            None => (t(lang, Msg::Unknown).to_owned(), theme.muted),
            Some(n) if n > 0 && label == Msg::SumPending => (n.to_string(), theme.warn),
            Some(n) => (n.to_string(), theme.title),
        };
        let cells = [
            (t(lang, label).to_owned(), theme.subtle),
            (value, style.add_modifier(Modifier::BOLD)),
        ];
        for (row, (text, style)) in rows.iter_mut().zip(cells) {
            if index > 0 {
                row.push(Span::raw("  "));
            }
            if theme.is_tonal() {
                let text = pad_to_width(&format!(" {text}"), tile_cols, theme.glyphs.ellipsis);
                row.push(Span::styled(text, theme.elevated.patch(style)));
            } else {
                let text = pad_to_width(&text, tile_cols.saturating_sub(2), theme.glyphs.ellipsis);
                row.push(Span::styled(theme.glyphs.bar, theme.rule));
                row.push(Span::raw(" "));
                row.push(Span::styled(text, style));
            }
        }
    }
    rows.map(|spans| Block::Text(Line::from(spans)))
}

/// The Agent's own status: details when connected, a calm explanation and
/// the sanitized fault detail when not. A dead Agent's endpoint never shows.
fn agent_blocks(state: &AppState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    if let Some(info) = state.agent.current() {
        return vec![
            Block::Headline(Tone::Ok, t(lang, Msg::AgentConnected).to_owned()),
            Block::Gap,
            Block::Field(
                t(lang, Msg::FieldVersion).into(),
                Line::raw(info.version.to_string()),
            ),
            Block::Field(
                t(lang, Msg::FieldEndpoint).into(),
                Line::raw(info.endpoint.to_string()),
            ),
            Block::Field(
                t(lang, Msg::FieldUptime).into(),
                Line::raw(human_duration(info.uptime_secs)),
            ),
        ];
    }
    let Some(fault) = state.agent.fault() else {
        let spin = Spinner {
            frame: state.spinner,
        }
        .symbol(theme);
        return vec![Block::Text(Line::styled(
            format!("{spin} {}", t(lang, Msg::AgentChecking)),
            theme.muted,
        ))];
    };
    let (status, help) = match fault.kind {
        FaultKind::AgentOffline => (Msg::AgentNotRunning, Msg::AgentOfflineHelp),
        FaultKind::AgentRefused => (Msg::AgentRefused, Msg::AgentRefusedHelp),
        _ => (Msg::AgentError, Msg::AgentErrorHelp),
    };
    let mut blocks = vec![
        Block::Headline(Tone::Err, t(lang, status).to_owned()),
        Block::Gap,
        Block::Text(Line::styled(t(lang, help), theme.subtle)),
    ];
    if !fault.detail.is_empty() {
        blocks.extend([Block::Gap, Block::Inset(fault.detail.to_string())]);
    }
    blocks
}

fn side_blocks(state: &AppState, width: usize) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let mut blocks: Vec<Block> = tiles(state, width).into();
    blocks.extend([Block::Gap, Block::Rule, Block::Gap]);
    let actions = state.overview_actions();
    if let Some(action) = actions.get(state.dashboard.cursor.min(actions.len().saturating_sub(1))) {
        let (title, desc) = action_copy(*action);
        blocks.extend([
            Block::Text(Line::styled(t(lang, title), theme.title)),
            Block::Text(Line::styled(t(lang, desc), theme.subtle)),
            Block::Gap,
            Block::Rule,
            Block::Gap,
        ]);
    }
    blocks.extend(agent_blocks(state));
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
    let mut rows = crate::widgets::layout(theme, &status_blocks(state), width);
    let room = usize::from(band.height).saturating_sub(rows.len());
    rows.extend(crate::widgets::layout(
        theme,
        &action_blocks(state, room, inline),
        width,
    ));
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
            let rows = crate::widgets::layout(theme, &side_blocks(state, width), width);
            render_rows(frame.buffer_mut(), band, 2, &rows, theme);
            divider(frame.buffer_mut(), theme, master, detail);
        }
        PaneLayout::One(rect) => draw_main(frame, state, rect, true),
    }
}
