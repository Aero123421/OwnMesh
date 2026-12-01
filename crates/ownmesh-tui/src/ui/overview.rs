//! Overview: readiness checklist, action cards, and known counts.

use super::chrome::field_line;
use crate::i18n::{t, Msg};
use crate::model::human_duration;
use crate::state::{AgentLink, AppState, FaultKind, OverviewAction};
use crate::widgets::{ActionCard, Badge, PaneLayout, SplitPane, Tone};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

const LABEL_COLS: usize = 14;

pub(super) fn action_copy(action: OverviewAction) -> (Msg, Msg) {
    match action {
        OverviewAction::Setup => (Msg::ActSetup, Msg::ActSetupDesc),
        OverviewAction::RepairAgent => (Msg::ActRepairAgent, Msg::ActRepairAgentDesc),
        OverviewAction::Approvals => (Msg::ActApprovals, Msg::ActApprovalsDesc),
        OverviewAction::Connector => (Msg::ActConnector, Msg::ActConnectorDesc),
        OverviewAction::Reauthenticate => (Msg::ActReauth, Msg::ActReauthDesc),
        OverviewAction::Devices => (Msg::ActDevices, Msg::ActDevicesDesc),
        OverviewAction::Workspaces => (Msg::ActWorkspaces, Msg::ActWorkspacesDesc),
        OverviewAction::Diagnostics => (Msg::ActDiagnostics, Msg::ActDiagnosticsDesc),
    }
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

/// One checklist row: `[ok]`-style badge, label, value.
fn check(state: &AppState, label: Msg, value: Msg, tone: Tone) -> Line<'static> {
    let theme = &state.theme;
    let mark = match tone {
        Tone::Ok => "ok",
        Tone::Muted => "..",
        Tone::Warn | Tone::Err => "!!",
    };
    let mut line = field_line(
        theme,
        t(state.lang, label),
        t(state.lang, value),
        LABEL_COLS,
    );
    line.spans
        .insert(0, Span::styled(format!("[{mark}] "), tone.style(theme)));
    if let Some(span) = line.spans.last_mut() {
        span.style = tone.style(theme);
    }
    line
}

fn checklist(state: &AppState) -> Vec<Line<'static>> {
    let Some(local) = state.snapshot() else {
        // The heading already says "checking" or "unreadable"; show why.
        return state
            .local
            .fault()
            .map(|fault| {
                vec![Line::styled(
                    fault.detail.as_str().to_owned(),
                    state.theme.err,
                )]
            })
            .unwrap_or_default();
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
    vec![
        check(state, Msg::ReadyServer, server, server_tone),
        check(state, Msg::ReadyAccount, account, account_tone),
        check(state, Msg::ReadyDevice, device, device_tone),
        check(state, Msg::ReadyAgent, agent, agent_tone),
    ]
}

/// Counts are shown only when known; otherwise "unknown", never zero.
fn summary(state: &AppState) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang = state.lang;
    let count =
        |n: Option<usize>| n.map_or_else(|| t(lang, Msg::Unknown).to_owned(), |n| n.to_string());
    let mut lines = vec![
        field_line(
            theme,
            t(lang, Msg::SumPending),
            &count(state.pending_count()),
            20,
        ),
        field_line(
            theme,
            t(lang, Msg::SumSessions),
            &count(state.sessions.known_len()),
            20,
        ),
        field_line(
            theme,
            t(lang, Msg::SumWorkspaces),
            &count(state.workspaces.known_len()),
            20,
        ),
    ];
    if let Some(info) = state.agent.current() {
        lines.push(Line::default());
        lines.push(field_line(
            theme,
            t(lang, Msg::FieldVersion),
            info.version.as_str(),
            20,
        ));
        lines.push(field_line(
            theme,
            t(lang, Msg::FieldEndpoint),
            info.endpoint.as_str(),
            20,
        ));
        lines.push(field_line(
            theme,
            t(lang, Msg::FieldUptime),
            &human_duration(info.uptime_secs),
            20,
        ));
    } else if let Some(fault) = state.agent.fault() {
        lines.push(Line::default());
        let status = match fault.kind {
            FaultKind::AgentOffline => Msg::AgentNotRunning,
            FaultKind::AgentRefused => Msg::AgentRefused,
            _ => Msg::AgentError,
        };
        lines.push(Line::styled(t(lang, status), theme.err));
        if !fault.detail.is_empty() {
            lines.push(Line::styled(fault.detail.as_str().to_owned(), theme.muted));
        }
    }
    lines
}

pub(super) fn draw(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let title = t(state.lang, Msg::NavOverview);
    match PaneLayout::for_area(area) {
        PaneLayout::Two { master, detail } => {
            let inner = SplitPane {
                theme,
                title,
                focused: true,
            }
            .frame(master, frame.buffer_mut());
            draw_main(frame, state, inner);
            let actions = state.overview_actions();
            let selected = actions.get(state.dashboard.cursor.min(actions.len().saturating_sub(1)));
            let detail_title = selected.map_or(title, |a| t(state.lang, action_copy(*a).0));
            let inner = SplitPane {
                theme,
                title: detail_title,
                focused: false,
            }
            .frame(detail, frame.buffer_mut());
            let mut lines = Vec::new();
            if let Some(action) = selected {
                lines.push(Line::styled(
                    t(state.lang, action_copy(*action).1),
                    theme.text,
                ));
                lines.push(Line::default());
            }
            lines.extend(summary(state));
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        }
        PaneLayout::One(rect) => {
            let inner = SplitPane {
                theme,
                title,
                focused: true,
            }
            .frame(rect, frame.buffer_mut());
            draw_main(frame, state, inner);
        }
    }
}

fn draw_main(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let (heading, tone) = heading(state);
    let checklist = checklist(state);
    let actions = state.overview_actions();
    let checklist_rows = u16::try_from(checklist.len()).unwrap_or(4);
    let [head, list, _, cards] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(checklist_rows),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(area);
    frame.render_widget(
        Line::from(Badge::new(t(state.lang, heading), tone).span(theme)),
        head,
    );
    frame.render_widget(Paragraph::new(checklist), list);
    let per_card: u16 = if usize::from(cards.height) >= actions.len() * 2 {
        2
    } else {
        1
    };
    let cursor = state.dashboard.cursor.min(actions.len().saturating_sub(1));
    // Keep the selected card visible when the list is taller than the area.
    let visible = usize::from((cards.height / per_card).max(1));
    let first = cursor.saturating_sub(visible.saturating_sub(1));
    for (slot, (index, action)) in actions
        .iter()
        .enumerate()
        .skip(first)
        .take(visible)
        .enumerate()
    {
        let (label, desc) = action_copy(*action);
        let y = cards.y + u16::try_from(slot).unwrap_or(0) * per_card;
        let rect = Rect {
            y,
            height: per_card,
            ..cards
        };
        frame.render_widget(
            ActionCard {
                theme,
                title: t(state.lang, label),
                description: t(state.lang, desc),
                selected: index == cursor,
            },
            rect,
        );
    }
}
