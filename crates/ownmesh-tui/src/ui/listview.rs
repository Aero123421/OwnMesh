//! Generic master/detail list view with honest loading, error, stale, and
//! empty states. Unknown is never drawn as an empty list.

use super::rows::{check_tone, Ctx, RowView};
use crate::i18n::{t, Msg};
use crate::model::{CheckLevel, DoctorVerdict};
use crate::state::{AppState, Fault, FaultKind, ListView, Pane, Phase};
use crate::widgets::{
    divider, layout, render_rows, scrollbar, window, Block, PaneLayout, Panel, Spinner, Tone,
};
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::Frame;

/// What differs between list views.
struct Spec {
    title: Msg,
    /// Shown before the first request (explicit-refresh views).
    idle: Msg,
    empty: Msg,
    loading: Msg,
}

const fn spec(title: Msg, idle: Msg, empty: Msg) -> Spec {
    Spec {
        title,
        idle,
        empty,
        loading: Msg::StateLoading,
    }
}

pub(super) fn fault_message(kind: FaultKind) -> Msg {
    match kind {
        FaultKind::AgentOffline => Msg::BlockAgentOffline,
        FaultKind::AgentRefused => Msg::BlockAgentRefused,
        FaultKind::NotConfigured => Msg::BlockNotConfigured,
        FaultKind::SignInRequired => Msg::BlockSignInRequired,
        FaultKind::LoginRejected => Msg::DevicesLoginRejected,
        FaultKind::CliMissing => Msg::BlockCliMissing,
        FaultKind::Other => Msg::StateFailed,
    }
}

fn ctx(state: &AppState) -> Ctx<'_> {
    Ctx {
        lang: state.lang,
        theme: &state.theme,
        local_device: state
            .snapshot()
            .and_then(|s| s.device_id.as_ref())
            .map(crate::sanitize::SafeText::as_str),
        can_decide: state.agent_link() == crate::state::AgentLink::Connected
            && !state.approvals.slot.is_stale(),
    }
}

fn spinner(state: &AppState) -> &'static str {
    Spinner {
        frame: state.spinner,
    }
    .symbol(&state.theme)
}

/// Status blocks above (or instead of) the rows.
fn status_blocks<R, M>(state: &AppState, view: &ListView<R, M>, spec: &Spec) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let waiting = |msg: Msg| {
        Block::Text(Line::styled(
            format!("{} {}", spinner(state), t(lang, msg)),
            theme.muted,
        ))
    };
    match view.slot.phase() {
        Phase::Idle if spec.idle == Msg::BlockAgentChecking && state.agent.is_loading() => {
            vec![waiting(Msg::BlockAgentChecking)]
        }
        Phase::Idle => vec![Block::Text(Line::styled(t(lang, spec.idle), theme.muted))],
        Phase::Loading { previous, fault } => {
            // A retry keeps showing why the last attempt failed.
            let mut blocks = fault
                .as_ref()
                .map(|fault| fault_blocks(state, fault, view.slot.is_stale()))
                .unwrap_or_default();
            if previous.is_none() {
                blocks.push(waiting(spec.loading));
            }
            blocks
        }
        Phase::Ready(listing) if listing.list.is_empty() => {
            vec![Block::Text(Line::styled(t(lang, spec.empty), theme.muted))]
        }
        Phase::Ready(_) => Vec::new(),
        Phase::Failed { fault, .. } => fault_blocks(state, fault, view.slot.is_stale()),
    }
}

/// Why the data is unknown, its sanitized detail, and a stale marker.
fn fault_blocks(state: &AppState, fault: &Fault, show_stale: bool) -> Vec<Block> {
    let mut blocks = vec![Block::Note(
        Tone::Err,
        t(state.lang, fault_message(fault.kind)).to_owned(),
    )];
    if !fault.detail.is_empty() {
        blocks.extend([Block::Gap, Block::Inset(fault.detail.to_string())]);
    }
    if show_stale {
        blocks.extend([
            Block::Gap,
            Block::Note(Tone::Warn, t(state.lang, Msg::StateStale).to_owned()),
        ]);
    }
    blocks.push(Block::Gap);
    blocks
}

fn draw_view<R: RowView, M>(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    view: &ListView<R, M>,
    spec: &Spec,
    head: &[Block],
    notes: &[Block],
) {
    match PaneLayout::for_area(area) {
        PaneLayout::Two { master, detail } => {
            draw_master(frame, state, master, view, spec, head);
            draw_detail(frame, state, detail, view, spec, notes);
            divider(frame.buffer_mut(), &state.theme, master, detail);
        }
        PaneLayout::One(rect) if view.focus == Pane::Detail && view.selected().is_some() => {
            draw_detail(frame, state, rect, view, spec, notes);
        }
        PaneLayout::One(rect) => draw_master(frame, state, rect, view, spec, head),
    }
}

fn draw_master<R: RowView, M>(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    view: &ListView<R, M>,
    spec: &Spec,
    head: &[Block],
) {
    let theme = &state.theme;
    let listing = view.slot.data();
    let meta = if view.slot.is_loading() && listing.is_some() {
        Some(Span::styled(spinner(state), theme.muted))
    } else {
        listing.map(|l| Span::styled(l.list.len().to_string(), theme.muted))
    };
    let band = Panel {
        theme,
        title: Some(t(state.lang, spec.title)),
        meta,
        focused: view.focus == Pane::Master,
    }
    .render(area, frame.buffer_mut());
    let width = usize::from(band.width.saturating_sub(4));
    let mut blocks = head.to_vec();
    blocks.extend(status_blocks(state, view, spec));
    let mut rows = layout(theme, &blocks, width);
    rows.truncate(usize::from(band.height));
    let mut track = None;
    if let Some(listing) = listing {
        let ctx = ctx(state);
        let items = listing.list.items();
        let room = usize::from(band.height).saturating_sub(rows.len());
        let shown = window(items.len(), listing.list.cursor(), room);
        let choices: Vec<Block> = shown
            .clone()
            .map(|index| Block::Choice {
                line: items[index].summary(&ctx),
                selected: index == listing.list.cursor(),
                hint: None,
            })
            .collect();
        // The scrollbar sits in the right gutter, beside the rows it tracks.
        let top = band.y + u16::try_from(rows.len()).unwrap_or(band.height);
        let rect = Rect::new(band.right().saturating_sub(1), top, 1, band.bottom() - top);
        track = Some((rect, items.len(), shown));
        rows.extend(layout(theme, &choices, width));
    }
    render_rows(frame.buffer_mut(), band, 2, &rows, theme);
    if let Some((rect, total, shown)) = track {
        scrollbar(frame.buffer_mut(), theme, rect, total, shown);
    }
}

fn draw_detail<R: RowView, M>(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    view: &ListView<R, M>,
    spec: &Spec,
    notes: &[Block],
) {
    let theme = &state.theme;
    let title = format!(
        "{} {} {}",
        t(state.lang, spec.title),
        theme.glyphs.pointer,
        t(state.lang, Msg::FieldDetail)
    );
    let band = Panel {
        theme,
        title: Some(title.as_str()),
        meta: None,
        focused: view.focus == Pane::Detail,
    }
    .render(area, frame.buffer_mut());
    let mut blocks = match view.selected() {
        Some(row) => row.detail(&ctx(state)),
        None => vec![Block::Text(Line::styled(
            t(state.lang, Msg::NoSelection),
            theme.muted,
        ))],
    };
    if !notes.is_empty() {
        blocks.extend([Block::Gap, Block::Rule, Block::Gap]);
        blocks.extend(notes.iter().cloned());
    }
    let rows = layout(theme, &blocks, usize::from(band.width.saturating_sub(4)));
    render_rows(frame.buffer_mut(), band, 2, &rows, theme);
}

pub(super) fn approvals(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavApprovals,
        Msg::BlockAgentChecking,
        Msg::ApprovalsEmpty,
    );
    draw_view(frame, state, area, &state.approvals, &spec, &[], &[]);
}

pub(super) fn sessions(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavSessions,
        Msg::BlockAgentChecking,
        Msg::SessionsEmpty,
    );
    draw_view(frame, state, area, &state.sessions, &spec, &[], &[]);
}

pub(super) fn workspaces(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavWorkspaces,
        Msg::BlockAgentChecking,
        Msg::WorkspacesEmpty,
    );
    let notes: Vec<Block> = state
        .workspaces
        .slot
        .data()
        .and_then(|listing| listing.meta.enforced)
        .map(|enforced| {
            let value = t(state.lang, if enforced { Msg::Yes } else { Msg::No });
            vec![Block::Field(
                t(state.lang, Msg::WorkspacesEnforced).to_owned(),
                Line::styled(value, state.theme.text),
            )]
        })
        .unwrap_or_default();
    draw_view(frame, state, area, &state.workspaces, &spec, &[], &notes);
}

pub(super) fn transfers(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavTransfers,
        Msg::BlockAgentChecking,
        Msg::TransfersEmpty,
    );
    let notes: Vec<Block> = [
        Msg::TransfersLocalPlan,
        Msg::TransfersLocalCopy,
        Msg::TransfersRelayOff,
        Msg::TransfersRelayFailClosed,
        Msg::TransfersNoLanPromise,
    ]
    .iter()
    .map(|msg| Block::Text(Line::styled(t(state.lang, *msg), state.theme.muted)))
    .collect();
    draw_view(frame, state, area, &state.transfers, &spec, &[], &notes);
}

pub(super) fn devices(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(Msg::DevicesInventory, Msg::DevicesHint, Msg::DevicesEmpty);
    let mut notes = Vec::new();
    if let Some(meta) = state.devices.slot.data().map(|listing| listing.meta) {
        if meta.truncated {
            notes.extend([
                Block::Note(Tone::Warn, t(state.lang, Msg::DevicesTruncated).to_owned()),
                Block::Gap,
            ]);
        }
        if meta.token_not_saved {
            notes.extend([
                Block::Note(
                    Tone::Err,
                    t(state.lang, Msg::DevicesTokenNotSaved).to_owned(),
                ),
                Block::Gap,
            ]);
        }
    }
    notes.push(Block::Text(Line::styled(
        t(state.lang, Msg::DevicesHint),
        state.theme.muted,
    )));
    draw_view(frame, state, area, &state.devices, &spec, &[], &notes);
}

pub(super) fn diagnostics(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = Spec {
        title: Msg::NavDiagnostics,
        idle: Msg::DiagNotRun,
        empty: Msg::DiagEmpty,
        loading: Msg::DiagRunning,
    };
    let head = state
        .diagnostics
        .slot
        .current()
        .map(|listing| {
            let (msg, level) = match listing.meta {
                DoctorVerdict::Healthy => (Msg::DiagHealthy, CheckLevel::Pass),
                DoctorVerdict::Warnings => (Msg::DiagWarnings, CheckLevel::Warn),
                DoctorVerdict::Errors => (Msg::DiagErrors, CheckLevel::Fail),
            };
            vec![
                Block::Headline(check_tone(level), t(state.lang, msg).to_owned()),
                Block::Gap,
            ]
        })
        .unwrap_or_default();
    draw_view(frame, state, area, &state.diagnostics, &spec, &head, &[]);
}
