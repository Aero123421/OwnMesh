//! Generic master/detail list view with honest loading, error, stale, and
//! empty states. Unknown is never drawn as an empty list.

use super::rows::{check_badge, Ctx, RowView};
use crate::i18n::{t, Msg};
use crate::model::{CheckLevel, DoctorVerdict};
use crate::state::{AppState, Fault, FaultKind, ListView, Pane, Phase};
use crate::widgets::{PaneLayout, Spinner, SplitPane};
use crate::width::truncate;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

/// What differs between list views.
struct Spec {
    title: Msg,
    /// Shown before the first request (explicit-refresh views).
    idle: Msg,
    empty: Msg,
    loading: Msg,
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
    }
}

/// Status lines above (or instead of) the rows.
fn status_lines<R, M>(state: &AppState, view: &ListView<R, M>, spec: &Spec) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang = state.lang;
    let spin = Spinner {
        frame: state.spinner,
    }
    .symbol(theme);
    match view.slot.phase() {
        Phase::Idle if spec.idle == Msg::BlockAgentChecking && state.agent.is_loading() => {
            vec![Line::styled(
                format!("{spin} {}", t(lang, Msg::BlockAgentChecking)),
                theme.muted,
            )]
        }
        Phase::Idle => vec![Line::styled(t(lang, spec.idle), theme.muted)],
        Phase::Loading { previous, fault } => {
            // A retry keeps showing why the last attempt failed.
            let mut lines = fault
                .as_ref()
                .map(|fault| fault_lines(state, fault, view.slot.is_stale()))
                .unwrap_or_default();
            if previous.is_none() {
                lines.push(Line::styled(
                    format!("{spin} {}", t(lang, spec.loading)),
                    theme.muted,
                ));
            }
            lines
        }
        Phase::Ready(listing) if listing.list.is_empty() => {
            vec![Line::styled(t(lang, spec.empty), theme.muted)]
        }
        Phase::Ready(_) => Vec::new(),
        Phase::Failed { fault, .. } => fault_lines(state, fault, view.slot.is_stale()),
    }
}

/// Why the data is unknown, its sanitized detail, and a stale marker.
fn fault_lines(state: &AppState, fault: &Fault, show_stale: bool) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let mut lines = vec![Line::styled(
        t(state.lang, fault_message(fault.kind)),
        theme.err,
    )];
    if !fault.detail.is_empty() {
        lines.push(Line::styled(fault.detail.as_str().to_owned(), theme.muted));
    }
    if show_stale {
        lines.push(Line::styled(t(state.lang, Msg::StateStale), theme.warn));
    }
    lines
}

fn draw_view<R: RowView, M>(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    view: &ListView<R, M>,
    spec: &Spec,
    notes: &[Line<'static>],
) {
    let theme = &state.theme;
    let title = t(state.lang, spec.title);
    let loading = view.slot.is_loading() && view.slot.data().is_some();
    let master_title = if loading {
        format!(
            "{title} {}",
            Spinner {
                frame: state.spinner
            }
            .symbol(theme)
        )
    } else {
        title.to_owned()
    };
    let detail_title = format!(
        "{title} {} {}",
        theme.glyphs.pointer,
        t(state.lang, Msg::FieldDetail)
    );
    match PaneLayout::for_area(area) {
        PaneLayout::Two { master, detail } => {
            let inner = SplitPane {
                theme,
                title: &master_title,
                focused: view.focus == Pane::Master,
            }
            .frame(master, frame.buffer_mut());
            draw_master(frame, state, inner, view, spec);
            let inner = SplitPane {
                theme,
                title: &detail_title,
                focused: view.focus == Pane::Detail,
            }
            .frame(detail, frame.buffer_mut());
            draw_detail(frame, state, inner, view, notes);
        }
        PaneLayout::One(rect) if view.focus == Pane::Detail && view.selected().is_some() => {
            let inner = SplitPane {
                theme,
                title: &detail_title,
                focused: true,
            }
            .frame(rect, frame.buffer_mut());
            draw_detail(frame, state, inner, view, notes);
        }
        PaneLayout::One(rect) => {
            let inner = SplitPane {
                theme,
                title: &master_title,
                focused: true,
            }
            .frame(rect, frame.buffer_mut());
            draw_master(frame, state, inner, view, spec);
        }
    }
}

fn draw_master<R: RowView, M>(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    view: &ListView<R, M>,
    spec: &Spec,
) {
    let status = status_lines(state, view, spec);
    let status_height = wrapped_height(&status, area.width).min(area.height);
    let status_area = Rect {
        height: status_height,
        ..area
    };
    frame.render_widget(
        Paragraph::new(status).wrap(Wrap { trim: true }),
        status_area,
    );
    let Some(listing) = view.slot.data() else {
        return;
    };
    // Wrapped status text can take more rows than lines; leave a gap.
    let used = if status_height == 0 {
        0
    } else {
        status_height + 1
    };
    let rows_area = Rect {
        y: area.y + used.min(area.height),
        height: area.height.saturating_sub(used),
        ..area
    };
    let ctx = ctx(state);
    let width = usize::from(rows_area.width);
    let items: Vec<ListItem<'_>> = listing
        .list
        .items()
        .iter()
        .map(|row| {
            ListItem::new(fit_line(
                row.summary(&ctx),
                width,
                state.theme.glyphs.ellipsis,
            ))
        })
        .collect();
    let mut list_state = ListState::default();
    if !items.is_empty() {
        list_state.select(Some(listing.list.cursor()));
    }
    let list = List::new(items).highlight_style(state.theme.selection);
    frame.render_stateful_widget(list, rows_area, &mut list_state);
}

/// Rows `lines` occupy when word-wrapped at `width` (upper bound).
pub(super) fn wrapped_height(lines: &[Line<'_>], width: u16) -> u16 {
    let width = usize::from(width.max(1));
    let rows: usize = lines
        .iter()
        .map(|line| {
            let cols = line.width();
            cols.div_ceil(width).max(1) + usize::from(cols > width)
        })
        .sum();
    u16::try_from(rows).unwrap_or(u16::MAX)
}

/// Cut a styled line to `width` columns, keeping span styles.
pub(super) fn fit_line(line: Line<'static>, width: usize, ellipsis: &str) -> Line<'static> {
    let mut used = 0;
    let mut spans = Vec::with_capacity(line.spans.len());
    for span in line.spans {
        let span_width = crate::width::display_width(&span.content);
        if used + span_width <= width {
            used += span_width;
            spans.push(span);
            continue;
        }
        let cut = truncate(&span.content, width.saturating_sub(used), ellipsis);
        spans.push(Span::styled(cut, span.style));
        break;
    }
    Line::from(spans)
}

fn draw_detail<R: RowView, M>(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    view: &ListView<R, M>,
    notes: &[Line<'static>],
) {
    let ctx = ctx(state);
    let mut lines = match view.selected() {
        Some(row) => row.detail(&ctx),
        None => vec![Line::styled(
            t(state.lang, Msg::NoSelection),
            state.theme.muted,
        )],
    };
    if !notes.is_empty() {
        lines.push(Line::default());
        lines.extend(notes.iter().cloned());
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

const fn spec(title: Msg, idle: Msg, empty: Msg) -> Spec {
    Spec {
        title,
        idle,
        empty,
        loading: Msg::StateLoading,
    }
}

pub(super) fn approvals(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavApprovals,
        Msg::BlockAgentChecking,
        Msg::ApprovalsEmpty,
    );
    draw_view(frame, state, area, &state.approvals, &spec, &[]);
}

pub(super) fn sessions(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavSessions,
        Msg::BlockAgentChecking,
        Msg::SessionsEmpty,
    );
    draw_view(frame, state, area, &state.sessions, &spec, &[]);
}

pub(super) fn workspaces(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavWorkspaces,
        Msg::BlockAgentChecking,
        Msg::WorkspacesEmpty,
    );
    let notes = state
        .workspaces
        .slot
        .data()
        .and_then(|listing| listing.meta.enforced)
        .map(|enforced| {
            let value = t(state.lang, if enforced { Msg::Yes } else { Msg::No });
            vec![super::chrome::field_line(
                &state.theme,
                t(state.lang, Msg::WorkspacesEnforced),
                value,
                26,
            )]
        })
        .unwrap_or_default();
    draw_view(frame, state, area, &state.workspaces, &spec, &notes);
}

pub(super) fn transfers(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(
        Msg::NavTransfers,
        Msg::BlockAgentChecking,
        Msg::TransfersEmpty,
    );
    let notes: Vec<Line<'static>> = [
        Msg::TransfersLocalPlan,
        Msg::TransfersLocalCopy,
        Msg::TransfersRelayOff,
        Msg::TransfersRelayFailClosed,
        Msg::TransfersNoLanPromise,
    ]
    .iter()
    .map(|msg| Line::styled(t(state.lang, *msg), state.theme.muted))
    .collect();
    draw_view(frame, state, area, &state.transfers, &spec, &notes);
}

pub(super) fn devices(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = spec(Msg::DevicesInventory, Msg::DevicesHint, Msg::DevicesEmpty);
    let mut notes = Vec::new();
    if let Some(meta) = state.devices.slot.data().map(|listing| listing.meta) {
        if meta.truncated {
            notes.push(Line::styled(
                t(state.lang, Msg::DevicesTruncated),
                state.theme.warn,
            ));
        }
        if meta.token_not_saved {
            notes.push(Line::styled(
                t(state.lang, Msg::DevicesTokenNotSaved),
                state.theme.err,
            ));
        }
    }
    notes.push(Line::styled(
        t(state.lang, Msg::DevicesHint),
        state.theme.muted,
    ));
    draw_view(frame, state, area, &state.devices, &spec, &notes);
}

pub(super) fn diagnostics(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let spec = Spec {
        title: Msg::NavDiagnostics,
        idle: Msg::DiagNotRun,
        empty: Msg::DiagEmpty,
        loading: Msg::DiagRunning,
    };
    let notes = state
        .diagnostics
        .slot
        .current()
        .map(|listing| {
            let (msg, level) = match listing.meta {
                DoctorVerdict::Healthy => (Msg::DiagHealthy, CheckLevel::Pass),
                DoctorVerdict::Warnings => (Msg::DiagWarnings, CheckLevel::Warn),
                DoctorVerdict::Errors => (Msg::DiagErrors, CheckLevel::Fail),
            };
            vec![Line::from(vec![
                check_badge(&ctx(state), level),
                Span::styled(format!(" {}", t(state.lang, msg)), Style::default()),
            ])]
        })
        .unwrap_or_default();
    draw_view(frame, state, area, &state.diagnostics, &spec, &notes);
}
