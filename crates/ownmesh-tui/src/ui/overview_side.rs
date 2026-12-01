//! Overview side column: three count cards, then live context. Context is
//! the waiting approval and the Agent runtime while connected, recovery
//! guidance while the Agent is down. A dead Agent's endpoint never shows.

use super::chrome::preset_name;
use super::overview::{action_copy, selected_action};
use crate::i18n::{t, Msg};
use crate::model::{human_duration, utc_timestamp, ApprovalStatus};
use crate::state::{AgentLink, AppState, FaultKind, OverviewAction};
use crate::theme::Theme;
use crate::widgets::{keycaps, Badge, Block, Spinner, Tone};
use crate::width::{display_width, pad_to_width, truncate};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};

/// Columns between two count cards.
const CARD_GAP: usize = 2;

/// One count card: label, value, caption, and the tone of its bar.
struct Count {
    label: Msg,
    value: Option<usize>,
    caption: Option<String>,
    tone: Tone,
}

fn counts(state: &AppState) -> [Count; 3] {
    let lang = state.lang;
    let pending = state.pending_count();
    let sessions = state.sessions.slot.current().map(|listing| {
        listing
            .list
            .items()
            .iter()
            .filter(|row| matches!(row.state.as_str(), "running" | "starting"))
            .count()
    });
    let enforced = state
        .workspaces
        .slot
        .current()
        .and_then(|listing| listing.meta.enforced);
    let count = |n: usize, msg: Msg| t(lang, msg).replace("{n}", &n.to_string());
    [
        Count {
            label: Msg::SumPending,
            value: pending,
            caption: pending.map(|n| match n {
                0 => t(lang, Msg::KpiAllClear).to_owned(),
                _ => t(lang, Msg::KpiAwaiting).to_owned(),
            }),
            tone: match pending {
                Some(0) => Tone::Ok,
                Some(_) => Tone::Warn,
                None => Tone::Muted,
            },
        },
        Count {
            label: Msg::SumSessions,
            value: state.sessions.known_len(),
            caption: sessions.map(|n| count(n, Msg::KpiActive)),
            tone: if sessions.is_some_and(|n| n > 0) {
                Tone::Ok
            } else {
                Tone::Muted
            },
        },
        Count {
            label: Msg::SumWorkspaces,
            value: state.workspaces.known_len(),
            caption: enforced.map(|on| {
                t(
                    lang,
                    if on {
                        Msg::KpiEnforced
                    } else {
                        Msg::KpiNotEnforced
                    },
                )
                .to_owned()
            }),
            tone: match enforced {
                Some(true) => Tone::Ok,
                Some(false) => Tone::Warn,
                None => Tone::Muted,
            },
        },
    ]
}

/// Three raised cards, three rows each: label, value, caption. A count is
/// shown only when known; otherwise "unknown", never zero.
fn count_cards(state: &AppState, width: usize) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let room = width.saturating_sub(CARD_GAP * 2);
    let mut rows = [Vec::new(), Vec::new(), Vec::new()];
    for (index, count) in counts(state).into_iter().enumerate() {
        // The last card takes the remainder so the row ends flush right.
        let card_cols = if index == 2 {
            room - room / 3 * 2
        } else {
            room / 3
        };
        let (value, value_style) = match count.value {
            None => (t(lang, Msg::Unknown).to_owned(), theme.muted),
            Some(n) if count.label == Msg::SumPending && n > 0 => {
                (n.to_string(), theme.warn.add_modifier(Modifier::BOLD))
            }
            Some(n) => (n.to_string(), theme.title),
        };
        let cells = [
            (t(lang, count.label).to_owned(), theme.muted),
            (value, value_style),
            (count.caption.unwrap_or_default(), theme.muted),
        ];
        for (row, (text, style)) in rows.iter_mut().zip(cells) {
            if index > 0 {
                row.push(Span::raw(" ".repeat(CARD_GAP)));
            }
            row.extend(card_cell(theme, count.tone, &text, style, card_cols));
        }
    }
    rows.into_iter()
        .map(|spans| Block::Text(Line::from(spans)))
        .collect()
}

/// One card row: the tone bar, then `text` padded to the card width.
fn card_cell(
    theme: &Theme,
    tone: Tone,
    text: &str,
    style: Style,
    cols: usize,
) -> [Span<'static>; 2] {
    let text = pad_to_width(
        &format!(" {text}"),
        cols.saturating_sub(1),
        theme.glyphs.ellipsis,
    );
    [
        Span::styled(theme.glyphs.bar, theme.elevated.patch(tone.style(theme))),
        Span::styled(text, theme.elevated.patch(style)),
    ]
}

/// The first waiting request, with a jump cue. Empty unless the queue is
/// known and something is pending.
fn approval_preview(state: &AppState, width: usize) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let Some(listing) = state.approvals.slot.current() else {
        return Vec::new();
    };
    let mut pending = listing
        .list
        .items()
        .iter()
        .filter(|row| row.status == ApprovalStatus::Pending);
    let Some(first) = pending.next() else {
        return Vec::new();
    };
    let more = pending.count();
    // `2` always opens Approvals; Enter does only while it is selected.
    let mut keys = vec!["2"];
    if selected_action(state) == Some(OverviewAction::Approvals) {
        keys.push(theme.glyphs.enter);
    }
    let mut cue = keycaps(theme, &keys);
    cue.spans.push(Span::styled(
        format!(" {}", t(lang, Msg::HintOpen)),
        theme.muted,
    ));
    let none = || t(lang, Msg::ValueNone).to_owned();
    let labels = [Msg::FieldRequester, Msg::FieldReason, Msg::FieldExpires];
    let label_cols = labels
        .iter()
        .map(|msg| display_width(t(lang, *msg)))
        .max()
        .unwrap_or(0);
    // One row: card chrome (3) and the label column (+2) come off the width.
    let reason_cols = width.saturating_sub(label_cols + 5);
    let reason = if first.reason.is_empty() {
        none()
    } else {
        truncate(first.reason.as_str(), reason_cols, theme.glyphs.ellipsis)
    };
    let field = |label: Msg, value: String, style: Style| {
        Block::Field(t(lang, label).to_owned(), Line::styled(value, style))
    };
    let card = vec![
        Block::Gap,
        Block::Split(
            Line::styled(first.capability.to_string(), theme.title),
            Line::styled(first.id.to_string(), theme.muted),
        ),
        field(Msg::FieldRequester, first.requester.to_string(), theme.text),
        field(Msg::FieldReason, reason, theme.subtle),
        field(
            Msg::FieldExpires,
            first.expires_at.map_or_else(none, utc_timestamp),
            theme.text,
        ),
        Block::Gap,
    ];
    let mut blocks = vec![
        Block::Section(t(lang, Msg::DashWaiting).to_owned(), Some(cue)),
        Block::Card(Tone::Warn, card),
    ];
    if more > 0 {
        let text = t(lang, Msg::DashMorePending).replace("{n}", &more.to_string());
        blocks.push(Block::Text(Line::styled(text, theme.muted)));
    }
    blocks.push(Block::Gap);
    blocks
}

/// The connected Agent: version, uptime, endpoint, and preset. `compact`
/// drops the endpoint to leave room for a waiting approval.
fn runtime(state: &AppState, compact: bool) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let Some(info) = state.agent.current() else {
        return Vec::new();
    };
    let field = |label: Msg, value: String| {
        Block::Field(t(lang, label).to_owned(), Line::styled(value, theme.text))
    };
    let preset = state.effective_preset().map_or(Msg::Unknown, preset_name);
    let mut card = vec![
        Block::Gap,
        field(Msg::FieldVersion, info.version.to_string()),
        field(Msg::FieldUptime, human_duration(info.uptime_secs)),
    ];
    if !compact {
        card.push(field(Msg::FieldEndpoint, info.endpoint.to_string()));
    }
    card.extend([
        field(Msg::SettingsPreset, t(lang, preset).to_owned()),
        Block::Gap,
    ]);
    let live = Badge::new(t(lang, Msg::AgentLive), Tone::Ok).span(theme);
    vec![
        Block::Section(t(lang, Msg::ReadyAgent).to_owned(), Some(Line::from(live))),
        Block::Card(Tone::Ok, card),
    ]
}

/// Why the Agent is unavailable, its sanitized detail in a well, and the
/// one action on the Overview that addresses it.
fn recovery(state: &AppState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let Some(fault) = state.agent.fault() else {
        return Vec::new();
    };
    let (status, help) = match fault.kind {
        FaultKind::AgentOffline => (Msg::AgentNotRunning, Msg::AgentOfflineHelp),
        FaultKind::AgentRefused => (Msg::AgentRefused, Msg::AgentRefusedHelp),
        _ => (Msg::AgentError, Msg::AgentErrorHelp),
    };
    let mut blocks = vec![
        Block::Headline(Tone::Err, t(lang, status).to_owned()),
        Block::Text(Line::styled(t(lang, help), theme.subtle)),
    ];
    if !fault.detail.is_empty() {
        blocks.extend([Block::Gap, Block::Inset(fault.detail.to_string())]);
    }
    let next = state
        .overview_actions()
        .into_iter()
        .find(|action| matches!(action, OverviewAction::Setup | OverviewAction::RepairAgent))
        .unwrap_or(OverviewAction::Diagnostics);
    let (title, desc) = action_copy(next);
    blocks.extend([
        Block::Gap,
        Block::Field(
            t(lang, Msg::DashNextStep).to_owned(),
            Line::from(vec![
                Span::styled(t(lang, title), theme.accent.add_modifier(Modifier::BOLD)),
                Span::styled(format!("  {}", t(lang, desc)), theme.muted),
            ]),
        ),
    ]);
    blocks
}

pub(super) fn side_blocks(state: &AppState, width: usize) -> Vec<Block> {
    let theme = &state.theme;
    let mut blocks = count_cards(state, width);
    blocks.push(Block::Gap);
    match state.agent_link() {
        AgentLink::Connected => {
            let preview = approval_preview(state, width);
            let compact = !preview.is_empty();
            blocks.extend(preview);
            blocks.extend(runtime(state, compact));
        }
        AgentLink::Checking => {
            let spin = Spinner {
                frame: state.spinner,
            }
            .symbol(theme);
            blocks.push(Block::Text(Line::styled(
                format!("{spin} {}", t(state.lang, Msg::AgentChecking)),
                theme.muted,
            )));
        }
        AgentLink::Offline | AgentLink::Refused | AgentLink::Error => {
            blocks.extend(recovery(state));
        }
    }
    blocks
}
