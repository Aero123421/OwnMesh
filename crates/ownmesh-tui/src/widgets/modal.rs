//! Compact centered dialog over a dimmed backdrop, sized to its content.

use super::doc::{layout, render_rows, Block};
use super::panes::centered;
use super::{key_hint, keycap};
use crate::theme::Theme;
use crate::width::{display_width, truncate};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, Widget};

/// Rows a modal adds around its body: border, title, gap, hairline, keys,
/// border. Without keys the hairline and keys give way to one gap.
const CHROME_ROWS: u16 = 6;
/// Columns from the frame's outer edge to the content: border, breathing room,
/// bar gutter. Leaving one space inside `│` keeps selection and note bars clear
/// of the dialog border.
const INSET: u16 = 4;

/// A dialog: a hairline frame, a bold title (with right-aligned meta, or an
/// `esc` cap when Esc closes it), a body of [`Block`]s, and a key-hint footer
/// under a hairline.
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
        let width = self
            .width
            .min(screen.width.saturating_sub(4))
            .max(20)
            .min(screen.width);
        let content = usize::from(width.saturating_sub(INSET * 2));
        let mut rows = layout(theme, &self.body, content);
        let chrome = if self.keys.is_empty() {
            CHROME_ROWS - 1
        } else {
            CHROME_ROWS
        };
        let max_body = screen.height.saturating_sub(2 + chrome);
        rows.truncate(usize::from(max_body));
        let body_rows = u16::try_from(rows.len()).unwrap_or(max_body);
        let area = centered(screen, width, body_rows + chrome);
        if area.width < INSET * 2 + 2 || area.height < chrome {
            return area;
        }
        Clear.render(area, buf);
        clip_left_edge(buf, area);
        buf.set_style(area, theme.elevated.patch(theme.text));
        frame(theme, area, buf);
        self.title_row(area, buf);
        let band = Rect::new(area.x + 2, area.y + 3, area.width - 4, body_rows);
        render_rows(buf, band, INSET - 2, &rows, theme);
        if !self.keys.is_empty() {
            let inner = area.width - INSET * 2;
            let rule = theme.glyphs.rule.repeat(usize::from(inner));
            let y = area.bottom() - 3;
            buf.set_string(area.x + INSET, y, rule, theme.rule);
            let line = key_line(theme, &self.keys);
            buf.set_line(area.x + INSET, y + 1, &line, inner);
        }
        area
    }

    fn title_row(&self, area: Rect, buf: &mut Buffer) {
        let theme = self.theme;
        let inner = usize::from(area.width - INSET * 2);
        let closes = self.keys.iter().any(|(key, _)| *key == "Esc");
        let meta = match &self.meta {
            Some(meta) => Span::styled(truncate(meta, inner, theme.glyphs.ellipsis), theme.muted),
            None if closes => keycap(theme, "esc"),
            None => Span::raw(""),
        };
        let meta_cols = display_width(&meta.content).min(inner);
        let room = if meta_cols > 0 {
            inner.saturating_sub(meta_cols + 2)
        } else {
            inner
        };
        let title = truncate(self.title, room, theme.glyphs.ellipsis);
        buf.set_stringn(area.x + INSET, area.y + 1, title, room, theme.title);
        if meta_cols > 0 {
            let cols = u16::try_from(meta_cols).unwrap_or(0);
            let x = area.right() - INSET - cols;
            buf.set_span(x, area.y + 1, &meta, cols);
        }
    }
}

/// A wide grapheme just left of `area` covers the dialog's first column, and
/// terminals then never draw the border there. Blank its visible half.
fn clip_left_edge(buf: &mut Buffer, area: Rect) {
    let Some(x) = area.x.checked_sub(1) else {
        return;
    };
    for y in area.y..area.bottom() {
        if let Some(cell) = buf.cell_mut((x, y)) {
            if display_width(cell.symbol()) > 1 {
                cell.set_symbol(" ");
            }
        }
    }
}

/// Rounded hairline border around `area`, on the dialog surface.
fn frame(theme: &Theme, area: Rect, buf: &mut Buffer) {
    let glyphs = theme.glyphs;
    let [top_left, top_right, bottom_left, bottom_right] = glyphs.corners;
    let edge = glyphs.rule.repeat(usize::from(area.width - 2));
    let bottom = area.bottom() - 1;
    buf.set_string(
        area.x,
        area.y,
        format!("{top_left}{edge}{top_right}"),
        theme.frame,
    );
    buf.set_string(
        area.x,
        bottom,
        format!("{bottom_left}{edge}{bottom_right}"),
        theme.frame,
    );
    for y in area.y + 1..bottom {
        buf.set_string(area.x, y, glyphs.vline, theme.frame);
        buf.set_string(area.right() - 1, y, glyphs.vline, theme.frame);
    }
}

/// `Enter confirm   Esc cancel` as key caps with muted labels.
fn key_line(theme: &Theme, keys: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (index, (key, label)) in keys.iter().enumerate() {
        if index > 0 {
            spans.push(Span::raw("   "));
        }
        spans.extend(key_hint(theme, key, label));
    }
    Line::from(spans)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::UiEnv;

    fn modal(theme: &Theme, body: Vec<Block>) -> (Rect, Buffer) {
        let screen = Rect::new(0, 0, 120, 40);
        let mut buf = Buffer::empty(screen);
        let area = Modal {
            theme,
            title: "Setup",
            meta: None,
            width: 72,
            body,
            keys: vec![("Esc", "close")],
        }
        .render(screen, &mut buf);
        (area, buf)
    }

    #[test]
    fn height_follows_the_content() {
        let theme = Theme::new(UiEnv::default());
        let (short, _) = modal(&theme, vec![Block::Text(Line::raw("done"))]);
        assert_eq!(short.height, 1 + CHROME_ROWS);
        let (long, _) = modal(&theme, vec![Block::Gap; 100]);
        assert_eq!(long.height, 38, "clamped to the screen, footer kept");
    }

    #[test]
    fn the_frame_closes_and_the_title_shows_an_esc_cap() {
        let theme = Theme::new(UiEnv::default());
        let (area, buf) = modal(&theme, vec![Block::Text(Line::raw("done"))]);
        let [top_left, top_right, bottom_left, bottom_right] = theme.glyphs.corners;
        let (right, bottom) = (area.right() - 1, area.bottom() - 1);
        assert_eq!(buf[(area.x, area.y)].symbol(), top_left);
        assert_eq!(buf[(right, area.y)].symbol(), top_right);
        assert_eq!(buf[(area.x, bottom)].symbol(), bottom_left);
        assert_eq!(buf[(right, bottom)].symbol(), bottom_right);
        let title: String = (area.x..area.right())
            .map(|x| buf[(x, area.y + 1)].symbol())
            .collect();
        assert!(
            title.contains("Setup") && title.contains(" esc "),
            "{title}"
        );
    }

    #[test]
    fn wide_text_behind_the_dialog_never_hides_its_left_border() {
        let theme = Theme::new(UiEnv::default());
        let screen = Rect::new(0, 0, 82, 12);
        let mut buf = Buffer::empty(screen);
        for y in 0..12 {
            buf.set_string(0, y, "あ".repeat(41), theme.text);
        }
        let area = Modal {
            theme: &theme,
            title: "Setup",
            meta: None,
            width: 40,
            body: vec![Block::Text(Line::raw("done"))],
            keys: Vec::new(),
        }
        .render(screen, &mut buf);
        assert_eq!(area.x % 2, 1, "the dialog starts inside a wide glyph");
        for y in area.y..area.bottom() {
            assert_eq!(display_width(buf[(area.x - 1, y)].symbol()), 1, "row {y}");
        }
        assert_eq!(buf[(area.x, area.y + 1)].symbol(), theme.glyphs.vline);
    }

    #[test]
    fn long_meta_and_tiny_screen_never_underflow_or_spill() {
        let theme = Theme::new(UiEnv::default());
        let screen = Rect::new(0, 0, 40, 14);
        let mut buf = Buffer::empty(screen);
        let area = Modal {
            theme: &theme,
            title: "Setup",
            meta: Some("非常に長いメタデータ文字列-extra-long-metadata-payload".into()),
            width: 30,
            body: vec![Block::Text(Line::raw("ok"))],
            keys: vec![("Esc", "close")],
        }
        .render(screen, &mut buf);
        for x in (0..area.x).chain(area.right()..screen.width) {
            assert_eq!(buf[(x, area.y + 1)].symbol(), " ", "spilled at col {x}");
        }

        let tiny = Rect::new(0, 0, 10, 4);
        let mut tiny_buf = Buffer::empty(tiny);
        Modal {
            theme: &theme,
            title: "Setup",
            meta: Some("1 / 5".into()),
            width: 40,
            body: vec![Block::Text(Line::raw("ok"))],
            keys: vec![("Esc", "close")],
        }
        .render(tiny, &mut tiny_buf);
    }
}
