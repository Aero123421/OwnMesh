//! One-line bars: header status, key hints, and toasts.

use super::Tone;
use crate::theme::Theme;
use crate::width::{display_width, truncate};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::Widget;

/// Header: status dot, left segments, an optional badge, and a
/// right-aligned tail (version).
///
/// Space for the dot, the badge, and the tail is reserved first; when the
/// rest runs out, trailing segments are dropped whole and the last
/// surviving one is cut.
#[derive(Debug, Clone)]
pub struct StatusBar<'a> {
    pub theme: &'a Theme,
    pub dot: Tone,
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
        let separator = self.theme.glyphs.separator;
        let badge_width = self.badge.as_ref().map_or(0, |badge| {
            display_width(separator) + display_width(&badge.content)
        });
        let line_room = width.saturating_sub(if show_tail { tail_width + 1 } else { 0 });
        let budget = line_room.saturating_sub(badge_width);
        let mut spans = vec![Span::styled(
            format!(" {} ", self.theme.glyphs.dot),
            self.dot.style(self.theme),
        )];
        let mut used = display_width(&spans[0].content);
        for (index, segment) in self.segments.into_iter().enumerate() {
            let sep = if index == 0 { "" } else { separator };
            let need = display_width(sep) + display_width(&segment.content);
            if used + need <= budget {
                spans.push(Span::styled(sep, self.theme.muted));
                spans.push(segment);
                used += need;
                continue;
            }
            let room = budget.saturating_sub(used + display_width(sep));
            if room > 2 {
                let cut = truncate(&segment.content, room, self.theme.glyphs.ellipsis);
                spans.push(Span::styled(sep, self.theme.muted));
                spans.push(Span::styled(cut, segment.style));
            }
            break;
        }
        if let Some(badge) = self.badge.filter(|_| used + badge_width <= line_room) {
            spans.push(Span::styled(separator, self.theme.muted));
            spans.push(badge);
        }
        Line::from(spans).render(area, buf);
        if show_tail {
            let x = area
                .right()
                .saturating_sub(u16::try_from(tail_width).unwrap_or(area.width));
            buf.set_span(x, area.y, &self.tail, area.width);
        }
    }
}

/// Bottom key-hint bar: `key label` pairs, dropping whole pairs that do not fit.
#[derive(Debug, Clone)]
pub struct KeyHintBar<'a> {
    pub theme: &'a Theme,
    pub hints: Vec<(&'a str, &'a str)>,
}

impl Widget for KeyHintBar<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let width = usize::from(area.width);
        let mut spans = vec![Span::raw(" ")];
        let mut used = 1;
        for (key, label) in self.hints {
            let need = display_width(key) + 1 + display_width(label) + 2;
            if used + need > width {
                break;
            }
            spans.push(Span::styled(key.to_owned(), self.theme.key));
            spans.push(Span::styled(format!(" {label}  "), self.theme.muted));
            used += need;
        }
        Line::from(spans).render(area, buf);
    }
}

/// Transient message rendered in place of the key hints.
#[derive(Debug, Clone)]
pub struct Toast<'a> {
    pub theme: &'a Theme,
    pub tone: Tone,
    pub text: String,
}

impl Widget for Toast<'_> {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let room = usize::from(area.width).saturating_sub(2);
        let text = truncate(&self.text, room, self.theme.glyphs.ellipsis);
        Line::from(vec![
            Span::raw(" "),
            Span::styled(text, self.tone.style(self.theme)),
        ])
        .render(area, buf);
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
    fn status_bar_keeps_dot_and_tail_when_segments_overflow() {
        let theme = Theme::new(UiEnv::default());
        let area = Rect::new(0, 0, 30, 1);
        let mut buf = Buffer::empty(area);
        StatusBar {
            theme: &theme,
            dot: Tone::Ok,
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
    fn hint_bar_drops_pairs_that_do_not_fit() {
        let theme = Theme::new(UiEnv::default());
        let area = Rect::new(0, 0, 20, 1);
        let mut buf = Buffer::empty(area);
        KeyHintBar {
            theme: &theme,
            hints: vec![("q", "quit"), ("Ctrl+K", "commands"), ("?", "help")],
        }
        .render(area, &mut buf);
        let text = row(&buf, 0);
        assert!(text.contains("q quit") && !text.contains("help"), "{text}");
    }
}
