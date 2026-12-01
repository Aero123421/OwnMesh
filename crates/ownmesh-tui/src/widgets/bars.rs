//! One-line bars: the header status bar and the key-hint footer.

use super::{key_hint, Tone};
use crate::theme::Theme;
use crate::width::{display_width, line_width, truncate};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;

/// Columns between header segments and between key-hint pairs.
const GAP: &str = "  ";

/// Header: a status mark, left segments joined by the theme separator, an
/// optional urgent badge, an optional aside, and a right-aligned tail.
///
/// Room for the mark, the badge, and the tail is reserved first; when the
/// rest runs out the aside goes first, then trailing segments are dropped
/// whole and the last surviving one is cut.
#[derive(Debug, Clone)]
pub struct StatusBar<'a> {
    pub theme: &'a Theme,
    pub mark: Span<'static>,
    pub segments: Vec<Span<'static>>,
    pub badge: Option<Span<'static>>,
    /// Shown left of the tail only when everything else fits.
    pub aside: Option<Line<'static>>,
    pub tail: Span<'static>,
}

impl Widget for StatusBar<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        if area.height == 0 || area.width == 0 {
            return;
        }
        let width = usize::from(area.width);
        let tail_width = display_width(&self.tail.content);
        let show_tail = tail_width + 4 <= width;
        let badge_width = self
            .badge
            .as_ref()
            .map_or(0, |badge| GAP.len() + display_width(&badge.content));
        let line_room = width.saturating_sub(if show_tail { tail_width + 2 } else { 0 });
        let budget = line_room.saturating_sub(badge_width);
        let separator = Span::styled(self.theme.glyphs.separator, self.theme.muted);
        let sep_cols = display_width(&separator.content);
        let mut used = display_width(&self.mark.content) + 1;
        let mut spans = vec![self.mark, Span::raw(" ")];
        let mut complete = true;
        for (index, segment) in self.segments.into_iter().enumerate() {
            let gap = if index == 0 { 0 } else { sep_cols };
            let need = gap + display_width(&segment.content);
            let lead = (index > 0).then(|| separator.clone());
            if used + need <= budget {
                spans.extend(lead);
                spans.push(segment);
                used += need;
                continue;
            }
            complete = false;
            let room = budget.saturating_sub(used + gap);
            if room > 2 {
                let cut = truncate(&segment.content, room, self.theme.glyphs.ellipsis);
                spans.extend(lead);
                spans.push(Span::styled(cut, segment.style));
            }
            break;
        }
        if let Some(badge) = self.badge.filter(|_| used + badge_width <= line_room) {
            used += badge_width;
            spans.push(Span::raw(GAP));
            spans.push(badge);
        }
        Line::from(spans).render(area, buf);
        let mut right = area.right();
        if show_tail {
            let cols = u16::try_from(tail_width).unwrap_or(area.width);
            right = right.saturating_sub(cols);
            buf.set_span(right, area.y, &self.tail, cols);
        }
        let aside = self
            .aside
            .filter(|aside| complete && used + line_width(aside) + 2 * GAP.len() <= line_room);
        if let Some(aside) = aside {
            let cols = u16::try_from(line_width(&aside)).unwrap_or(0);
            let x = right.saturating_sub(cols).saturating_sub(2);
            buf.set_line(x, area.y, &aside, cols);
        }
    }
}

/// Footer: contextual hints (or a transient notice) on the left, global
/// hints on the right. Whole pairs are dropped when the bar runs short:
/// contextual ones from the end first, then global ones from the front, so
/// the rightmost global hint (quit) survives longest.
#[derive(Debug, Clone)]
pub struct KeyHintBar<'a> {
    pub theme: &'a Theme,
    pub left: Vec<(&'a str, &'a str)>,
    pub right: Vec<(&'a str, &'a str)>,
    pub notice: Option<(Tone, String)>,
}

impl KeyHintBar<'_> {
    /// Key caps with their labels, `GAP` apart; widths come from these spans.
    fn line(&self, pairs: &[(&str, &str)]) -> Line<'static> {
        let mut spans = Vec::new();
        for (index, (key, label)) in pairs.iter().enumerate() {
            if index > 0 {
                spans.push(Span::raw(GAP));
            }
            spans.extend(key_hint(self.theme, key, label));
        }
        Line::from(spans)
    }
}

impl Widget for KeyHintBar<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        if area.height == 0 || area.width == 0 {
            return;
        }
        let width = usize::from(area.width);
        let mut right = self.right.clone();
        let notice_cols = self
            .notice
            .as_ref()
            .map_or(0, |(_, text)| display_width(text) + 2);
        while !right.is_empty()
            && line_width(&self.line(&right)) + notice_cols.min(width / 2) + 2 > width
        {
            right.remove(0);
        }
        let right_line = self.line(&right);
        let right_cols = line_width(&right_line);
        let room = width.saturating_sub(right_cols + if right.is_empty() { 0 } else { 3 });
        let left_line = if let Some((tone, text)) = &self.notice {
            let style = tone.style(self.theme);
            let text = truncate(text, room.saturating_sub(2), self.theme.glyphs.ellipsis);
            Line::from(vec![
                Span::styled(tone.mark(self.theme), style),
                Span::raw(" "),
                Span::styled(text, style),
            ])
        } else {
            let mut left = self.left.clone();
            while !left.is_empty() && line_width(&self.line(&left)) > room {
                left.pop();
            }
            self.line(&left)
        };
        left_line.render(area, buf);
        if !right.is_empty() {
            let x = area
                .right()
                .saturating_sub(u16::try_from(right_cols).unwrap_or(area.width));
            buf.set_line(x, area.y, &right_line, area.right().saturating_sub(x));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::UiEnv;

    fn row(buf: &Buffer, y: u16) -> String {
        (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect()
    }

    #[test]
    fn status_bar_keeps_mark_badge_and_tail_when_segments_overflow() {
        let theme = Theme::new(UiEnv::default());
        let area = Rect::new(0, 0, 30, 1);
        let mut buf = Buffer::empty(area);
        StatusBar {
            theme: &theme,
            mark: Span::raw("*"),
            segments: vec![
                Span::raw("OwnMesh"),
                Span::raw("a-very-long-device-name-here"),
            ],
            badge: Some(Span::raw("! 3")),
            aside: Some(Line::raw("Ctrl+K commands")),
            tail: Span::raw("v1.2.3"),
        }
        .render(area, &mut buf);
        let text = row(&buf, 0);
        assert!(
            text.contains("OwnMesh") && text.contains("! 3") && text.ends_with("v1.2.3"),
            "{text}"
        );
        assert!(!text.contains("Ctrl+K"), "the aside goes first: {text}");
    }

    #[test]
    fn status_bar_shows_the_aside_when_everything_fits() {
        let theme = Theme::new(UiEnv::default());
        let area = Rect::new(0, 0, 60, 1);
        let mut buf = Buffer::empty(area);
        StatusBar {
            theme: &theme,
            mark: Span::raw("*"),
            segments: vec![Span::raw("OwnMesh"), Span::raw("dev")],
            badge: None,
            aside: Some(Line::raw("Ctrl+K commands")),
            tail: Span::raw("v1.2.3"),
        }
        .render(area, &mut buf);
        let text = row(&buf, 0);
        assert!(
            text.contains("OwnMesh · dev") && text.ends_with("Ctrl+K commands  v1.2.3"),
            "{text}"
        );
    }

    #[test]
    fn hints_drop_contextual_pairs_before_quit() {
        let theme = Theme::new(UiEnv::default());
        let area = Rect::new(0, 0, 30, 1);
        let mut buf = Buffer::empty(area);
        KeyHintBar {
            theme: &theme,
            left: vec![("Enter", "open"), ("r", "refresh")],
            right: vec![("Ctrl+K", "commands"), ("?", "help"), ("q", "quit")],
            notice: None,
        }
        .render(area, &mut buf);
        let text = row(&buf, 0);
        assert!(
            text.ends_with("q quit") && !text.contains("refresh"),
            "{text}"
        );
    }

    #[test]
    fn a_notice_replaces_the_contextual_hints() {
        let theme = Theme::new(UiEnv::default());
        let area = Rect::new(0, 0, 60, 1);
        let mut buf = Buffer::empty(area);
        KeyHintBar {
            theme: &theme,
            left: vec![("Enter", "open")],
            right: vec![("q", "quit")],
            notice: Some((Tone::Ok, "Settings saved.".into())),
        }
        .render(area, &mut buf);
        let text = row(&buf, 0);
        assert!(
            text.contains("Settings saved.") && !text.contains("open") && text.ends_with("q quit"),
            "{text}"
        );
    }

    #[test]
    fn zero_height_key_hint_bar_leaves_buffer_untouched() {
        let theme = Theme::new(UiEnv::default());
        let mut buf = Buffer::empty(Rect::new(0, 0, 40, 2));
        KeyHintBar {
            theme: &theme,
            left: vec![("Enter", "open")],
            right: vec![("q", "quit")],
            notice: None,
        }
        .render(Rect::new(0, 0, 40, 0), &mut buf);
        assert_eq!(row(&buf, 0).trim(), "");
    }
}
