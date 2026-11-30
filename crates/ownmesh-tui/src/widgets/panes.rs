//! Area-level widgets: responsive master/detail split, action cards, modals.

use crate::theme::Theme;
use crate::width::truncate;
use ratatui::buffer::Buffer;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Widget, Wrap};

/// Width from which master and detail are shown side by side.
pub const TWO_PANE_MIN_COLS: u16 = 108;

/// Responsive body split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneLayout {
    /// `>= 108` columns: master 42 %, detail 58 %.
    Two { master: Rect, detail: Rect },
    /// Narrower: one pane, drill down with Enter, back with Esc.
    One(Rect),
}

impl PaneLayout {
    #[must_use]
    pub fn for_area(area: Rect) -> Self {
        if area.width >= TWO_PANE_MIN_COLS {
            let [master, detail] =
                Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)])
                    .areas(area);
            Self::Two { master, detail }
        } else {
            Self::One(area)
        }
    }
}

/// A bordered pane with a title; `focused` highlights the border.
#[derive(Debug, Clone, Copy)]
pub struct SplitPane<'a> {
    pub theme: &'a Theme,
    pub title: &'a str,
    pub focused: bool,
}

impl SplitPane<'_> {
    /// Draw the frame and return the inner area for content.
    pub fn frame(self, area: Rect, buf: &mut Buffer) -> Rect {
        let style = if self.focused {
            self.theme.border_focus
        } else {
            self.theme.border
        };
        let room = usize::from(area.width).saturating_sub(4);
        let title = truncate(self.title, room, self.theme.glyphs.ellipsis);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(self.theme.glyphs.border)
            .border_style(style)
            .title(Span::styled(format!(" {title} "), self.theme.title));
        let inner = block.inner(area);
        block.render(area, buf);
        inner
    }
}

/// One Overview action: pointer, bold title, muted description.
#[derive(Debug, Clone, Copy)]
pub struct ActionCard<'a> {
    pub theme: &'a Theme,
    pub title: &'a str,
    pub description: &'a str,
    pub selected: bool,
}

impl Widget for ActionCard<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let width = usize::from(area.width);
        let pointer = if self.selected {
            self.theme.glyphs.pointer
        } else {
            " "
        };
        let title_style = if self.selected {
            self.theme.selection
        } else {
            self.theme.text.add_modifier(Modifier::BOLD)
        };
        let title = truncate(
            self.title,
            width.saturating_sub(3),
            self.theme.glyphs.ellipsis,
        );
        let mut lines = vec![Line::from(vec![
            Span::styled(format!("{pointer} "), self.theme.accent),
            Span::styled(format!(" {title} "), title_style),
        ])];
        if area.height > 1 {
            let desc = truncate(
                self.description,
                width.saturating_sub(4),
                self.theme.glyphs.ellipsis,
            );
            lines.push(Line::from(Span::styled(
                format!("    {desc}"),
                self.theme.muted,
            )));
        }
        Paragraph::new(lines).render(area, buf);
    }
}

/// `width` x `height` rectangle centered in `area` (clamped to it).
#[must_use]
pub fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

/// Cleared, bordered, centered modal frame.
#[derive(Debug, Clone, Copy)]
pub struct Modal<'a> {
    pub theme: &'a Theme,
    pub title: &'a str,
    pub width: u16,
    pub height: u16,
    pub border: Style,
}

impl Modal<'_> {
    /// Clear and frame the modal; returns its inner area.
    pub fn frame(self, screen: Rect, buf: &mut Buffer) -> Rect {
        let area = centered(screen, self.width, self.height);
        Clear.render(area, buf);
        let room = usize::from(area.width).saturating_sub(4);
        let title = truncate(self.title, room, self.theme.glyphs.ellipsis);
        let block = Block::default()
            .borders(Borders::ALL)
            .border_set(self.theme.glyphs.border)
            .border_style(self.border)
            .title(Span::styled(format!(" {title} "), self.theme.title));
        let inner = block.inner(area);
        block.render(area, buf);
        inner
    }
}

/// Yes/no confirmation modal.
#[derive(Debug, Clone)]
pub struct ConfirmModal<'a> {
    pub theme: &'a Theme,
    pub title: &'a str,
    pub body: Vec<Line<'static>>,
    pub confirm: &'a str,
    pub cancel: &'a str,
}

impl Widget for ConfirmModal<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let inner = Modal {
            theme: self.theme,
            title: self.title,
            width: 64,
            height: 11,
            border: self.theme.warn,
        }
        .frame(area, buf);
        let [body, keys] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(inner);
        Paragraph::new(self.body)
            .wrap(Wrap { trim: true })
            .style(self.theme.text)
            .render(body, buf);
        Line::from(vec![
            Span::styled("Enter", self.theme.key),
            Span::styled(format!(" {}   ", self.confirm), self.theme.muted),
            Span::styled("Esc", self.theme.key),
            Span::styled(format!(" {}", self.cancel), self.theme.muted),
        ])
        .render(keys, buf);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_switches_at_108_columns() {
        assert!(matches!(
            PaneLayout::for_area(Rect::new(0, 0, 107, 20)),
            PaneLayout::One(_)
        ));
        let PaneLayout::Two { master, detail } = PaneLayout::for_area(Rect::new(0, 0, 120, 20))
        else {
            panic!("expected two panes");
        };
        assert_eq!(master.width + detail.width, 120);
        assert!(master.width < detail.width);
    }

    #[test]
    fn centered_never_exceeds_the_screen() {
        let screen = Rect::new(0, 0, 40, 10);
        let r = centered(screen, 100, 100);
        assert_eq!(r, screen);
    }
}
