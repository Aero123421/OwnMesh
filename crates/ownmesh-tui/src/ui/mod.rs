//! Rendering: `draw(frame, &AppState)` is a pure function of state.
//!
//! Layout: a 1-line header bar, a 1-line tab strip, the body, and a 1-line
//! key-hint bar. Content sits in a centered column at most 144 columns wide.
//! Bodies switch between two panes (>= 110 terminal columns, 108-column body)
//! and one pane with Enter / Esc drill-down (80-109 columns).

mod chrome;
mod listview;
mod overlays;
mod overview;
mod overview_side;
mod rows;
mod settings;
mod wizard;

use crate::i18n::{t, Msg};
use crate::state::{AppState, View};
use crate::theme::ascii_fold;
use crate::widgets::{centered, column};
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::text::Line;
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

/// Smallest supported terminal.
pub const MIN_COLS: u16 = 80;
pub const MIN_ROWS: u16 = 24;

/// Draw one full frame.
pub fn draw(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    frame.buffer_mut().set_style(area, state.theme.canvas);
    if area.width < MIN_COLS || area.height < MIN_ROWS {
        draw_too_small(frame, state, area);
    } else {
        let [header, tabs, body, hints] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(area);
        chrome::header(frame, state, header);
        chrome::tabs(frame, state, tabs);
        draw_body(frame, state, body_area(body));
        chrome::hints(frame, state, hints);
        overlays::draw(frame, state);
    }
    if state.theme.env.ascii {
        fold_to_ascii(frame.buffer_mut());
    }
}

/// The body inside the centered column, one row and column clear of the
/// chrome and the screen edges.
fn body_area(body: Rect) -> Rect {
    let column = column(body);
    Rect {
        x: column.x + 1,
        y: column.y + 1,
        width: column.width.saturating_sub(2),
        height: column.height.saturating_sub(2),
    }
}

fn draw_body(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    match state.view {
        View::Overview => overview::draw(frame, state, area),
        View::Settings => settings::draw_settings(frame, state, area),
        View::Activity => settings::draw_activity(frame, state, area),
        View::Passkeys => settings::draw_passkeys(frame, state, area),
        View::Approvals => listview::approvals(frame, state, area),
        View::Devices => listview::devices(frame, state, area),
        View::Workspaces => listview::workspaces(frame, state, area),
        View::Sessions => listview::sessions(frame, state, area),
        View::Transfers => listview::transfers(frame, state, area),
        View::Diagnostics => listview::diagnostics(frame, state, area),
    }
}

/// ASCII mode promises no Unicode symbol in any cell, whatever its source:
/// glyphs are ASCII already, and catalog copy or remote text is folded here.
fn fold_to_ascii(buf: &mut Buffer) {
    for cell in &mut buf.content {
        let mut chars = cell.symbol().chars();
        if let (Some(ch), None) = (chars.next(), chars.next()) {
            if let Some(folded) = ascii_fold(ch) {
                cell.set_char(folded);
            }
        }
    }
}

fn draw_too_small(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let text = t(state.lang, Msg::TooSmall)
        .replace("{w}", &area.width.to_string())
        .replace("{h}", &area.height.to_string());
    let lines = vec![
        Line::styled(text, state.theme.warn),
        Line::styled(
            format!("q {}", t(state.lang, Msg::HintQuit)),
            state.theme.muted,
        ),
    ];
    let rect = centered(area, area.width.saturating_sub(4), 4);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), rect);
}

#[cfg(test)]
mod craft_tests;
#[cfg(test)]
mod design_tests;
#[cfg(test)]
mod render_tests;
#[cfg(test)]
mod safety_tests;
