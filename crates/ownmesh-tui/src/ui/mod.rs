//! Rendering: `draw(frame, &AppState)` is a pure function of state.
//!
//! Layout: 1-line header, 1-line tab bar, full-width body, 1-line key-hint
//! bar. Bodies switch between two panes (>= 108 columns) and one pane with
//! Enter / Esc drill-down (80-107 columns).

mod chrome;
mod listview;
mod overlays;
mod overview;
mod rows;
mod settings;
mod wizard;

use crate::i18n::{t, Msg};
use crate::state::{AppState, View};
use crate::widgets::centered;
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
    if area.width < MIN_COLS || area.height < MIN_ROWS {
        draw_too_small(frame, state, area);
        return;
    }
    let [header, tabs, body, hints] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
    ])
    .areas(area);
    chrome::header(frame, state, header);
    chrome::tabs(frame, state, tabs);
    draw_body(frame, state, body);
    chrome::hints(frame, state, hints);
    overlays::draw(frame, state);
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
    let rect = centered(area, area.width, 4);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), rect);
}

#[cfg(test)]
mod render_tests;
#[cfg(test)]
mod safety_tests;
