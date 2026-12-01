//! One-line bars: the header status bar and the key-hint footer.

use super::Tone;
use crate::theme::Theme;
use crate::width::{display_width, truncate};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;

/// Columns between header segments and between key-hint pairs.
const GAP: &str = "  ";

/// Header: a status mark, left segments, an optional urgent badge, and a
/// right-aligned tail (version).
///
/// Room for the mark, the badge, and the tail is reserved first; when the
/// rest runs out, trailing segments are dropped whole and the last
/// surviving one is cut.
#[derive(Debug, Clone)]
pub struct StatusBar<'a> {
    pub theme: &'a Theme,
    pub mark: Span<'static>,
    pub segments: Vec<Span<'static>>,
    pub badge: Option<Span<'static>>,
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
        let mut used = display_width(&self.mark.content) + 1;
        let mut spans = vec![self.mark, Span::raw(" ")];
        for (index, segment) in self.segments.into_iter().enumerate() {
            let gap = if index == 0 { "" } else { GAP };
            let need = gap.len() + display_width(&segment.content);
            if used + need <= budget {
                spans.push(Span::raw(gap));
                spans.push(segment);
                used += need;
                continue;
            }
            let room = budget.saturating_sub(used + gap.len());
            if room > 2 {
                let cut = truncate(&segment.content, room, self.theme.glyphs.ellipsis);
                spans.push(Span::raw(gap));
                spans.push(Span::styled(cut, segment.style));
            }
            break;
        }
        if let Some(badge) = self.badge.filter(|_| used + badge_width <= line_room) {
            spans.push(Span::raw(GAP));
            spans.push(badge);
        }
        Line::from(spans).render(area, buf);
        if show_tail {
            let x = area
                .right()
                .saturating_sub(u16::try_from(tail_width).unwrap_or(area.width));
            buf.set_span(x, area.y, &self.tail, area.right().saturating_sub(x));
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

fn pair_width(key: &str, label: &str) -> usize {
    display_width(key) + 1 + display_width(label)
}

fn group_width(pairs: &[(&str, &str)]) -> usize {
    pairs
        .iter()
        .map(|(k, l)| pair_width(k, l) + GAP.len())
        .sum::<usize>()
        .saturating_sub(GAP.len())
}

impl KeyHintBar<'_> {
    fn spans(&self, pairs: &[(&str, &str)]) -> Vec<Span<'static>> {
        let mut spans = Vec::new();
        for (index, (key, label)) in pairs.iter().enumerate() {
            if index > 0 {
                spans.push(Span::raw(GAP));
            }
            spans.push(Span::styled((*key).to_owned(), self.theme.key));
            spans.push(Span::styled(format!(" {label}"), self.theme.muted));
        }
        spans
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
        while !right.is_empty() && group_width(&right) + notice_cols.min(width / 2) + 2 > width {
            right.remove(0);
        }
        let right_cols = group_width(&right);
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
            while !left.is_empty() && group_width(&left) > room {
                left.pop();
            }
            Line::from(self.spans(&left))
        };
        left_line.render(area, buf);
        if !right.is_empty() {
            let x = area
                .right()
                .saturating_sub(u16::try_from(right_cols).unwrap_or(area.width));
            buf.set_line(
                x,
                area.y,
                &Line::from(self.spans(&right)),
                area.right().saturating_sub(x),
            );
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
            tail: Span::raw("v1.2.3"),
        }
        .render(area, &mut buf);
        let text = row(&buf, 0);
        assert!(
            text.contains("OwnMesh") && text.contains("! 3") && text.ends_with("v1.2.3"),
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
