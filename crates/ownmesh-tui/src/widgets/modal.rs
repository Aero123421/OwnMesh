//! Compact centered dialog over a dimmed backdrop, sized to its content.

use super::doc::{layout, render_rows, Block};
use super::panes::centered;
use crate::theme::Theme;
use crate::width::{display_width, truncate};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Widget};

/// Rows a modal adds around its body: padding, title, gap, gap, keys, padding.
const CHROME_ROWS: u16 = 6;

/// A dialog: bold title (with optional right-aligned meta), a body of
/// [`Block`]s, and a key-hint footer pinned to the bottom.
#[derive(Debug, Clone)]
pub struct Modal<'a> {
    pub theme: &'a Theme,
    pub title: &'a str,
    pub meta: Option<String>,
    /// Preferred outer width; clamped to the screen.
    pub width: u16,
    pub body: Vec<Block>,
    pub keys: Vec<(&'a str, &'a str)>,
}

impl Modal<'_> {
    /// Dim `screen`, then draw the dialog centered on it. Returns its area.
    pub fn render(self, screen: Rect, buf: &mut Buffer) -> Rect {
        let theme = self.theme;
        buf.set_style(screen, theme.backdrop);
        let width = self.width.min(screen.width.saturating_sub(4)).max(20);
        let content = usize::from(width.saturating_sub(4));
        let mut rows = layout(theme, &self.body, content);
        let chrome = if self.keys.is_empty() {
            CHROME_ROWS - 2
        } else {
            CHROME_ROWS
        };
        let max_body = screen.height.saturating_sub(2 + chrome);
        rows.truncate(usize::from(max_body));
        let body_rows = u16::try_from(rows.len()).unwrap_or(max_body);
        let area = centered(screen, width, body_rows + chrome);
        Clear.render(area, buf);
        buf.set_style(area, theme.elevated.patch(theme.text));
        if !theme.is_tonal() {
            let rule = theme.glyphs.rule.repeat(usize::from(area.width));
            buf.set_string(area.x, area.y, &rule, theme.rule);
            buf.set_string(area.x, area.bottom() - 1, &rule, theme.rule);
        }
        self.title_row(area, buf);
        let band = Rect::new(area.x, area.y + 3, area.width, body_rows);
        render_rows(buf, band, 2, &rows, theme);
        if !self.keys.is_empty() {
            let line = key_line(theme, &self.keys);
            buf.set_line(area.x + 2, area.bottom() - 2, &line, area.width - 4);
        }
        area
    }

    fn title_row(&self, area: Rect, buf: &mut Buffer) {
        let theme = self.theme;
        let meta = self.meta.as_deref().unwrap_or_default();
        let meta_cols = display_width(meta);
        let room = usize::from(area.width - 4).saturating_sub(meta_cols + 2);
        let title = truncate(self.title, room, theme.glyphs.ellipsis);
        buf.set_string(area.x + 2, area.y + 1, title, theme.title);
        if meta_cols > 0 {
            let x = area.right() - 2 - u16::try_from(meta_cols).unwrap_or(0);
            buf.set_string(x, area.y + 1, meta, theme.muted);
        }
    }
}

/// `Enter confirm   Esc cancel` with highlighted key caps.
fn key_line(theme: &Theme, keys: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (index, (key, label)) in keys.iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw("   "));
        }
        spans.push(Span::styled((*key).to_owned(), theme.key));
        spans.push(Span::styled(format!(" {label}"), theme.muted));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::UiEnv;

    fn modal(theme: &Theme, body: Vec<Block>) -> Rect {
        let screen = Rect::new(0, 0, 120, 40);
        let mut buf = Buffer::empty(screen);
        Modal {
            theme,
            title: "Setup",
            meta: None,
            width: 72,
            body,
            keys: vec![("Enter", "close")],
        }
        .render(screen, &mut buf)
    }

    #[test]
    fn height_follows_the_content() {
        let theme = Theme::new(UiEnv::default());
        let short = modal(&theme, vec![Block::Text(Line::raw("done"))]);
        assert_eq!(short.height, 1 + CHROME_ROWS);
        let long = modal(&theme, vec![Block::Gap; 100]);
        assert_eq!(long.height, 38, "clamped to the screen, footer kept");
    }
}
