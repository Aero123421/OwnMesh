//! Area-level layout: the centered content column, the responsive
//! master/detail split, and borderless panels.

use crate::theme::Theme;
use crate::width::{display_width, truncate};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Span;
use std::ops::Range;

/// Width from which master and detail are shown side by side.
pub const TWO_PANE_MIN_COLS: u16 = 108;
/// Content never stretches wider than this; wider terminals center it.
pub const MAX_COLS: u16 = 144;
/// Columns between two panes.
const GUTTER: u16 = 2;

/// The centered content column inside `area`.
#[must_use]
pub fn column(area: Rect) -> Rect {
    centered(area, area.width.min(MAX_COLS), area.height)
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

/// Responsive body split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneLayout {
    /// `>= 108` columns: master 42 %, a gutter, detail 58 %.
    Two { master: Rect, detail: Rect },
    /// Narrower: one pane, drill down with Enter, back with Esc.
    One(Rect),
}

impl PaneLayout {
    #[must_use]
    pub fn for_area(area: Rect) -> Self {
        Self::split(area, 42)
    }

    /// Like [`Self::for_area`] with the master taking `percent` of the room.
    #[must_use]
    pub fn split(area: Rect, percent: u16) -> Self {
        if area.width < TWO_PANE_MIN_COLS {
            return Self::One(area);
        }
        let room = area.width - GUTTER;
        let master_width = room * percent.min(100) / 100;
        let master = Rect {
            width: master_width,
            ..area
        };
        let detail = Rect {
            x: area.x + master_width + GUTTER,
            width: room - master_width,
            ..area
        };
        Self::Two { master, detail }
    }
}

/// Flat modes paint no surfaces, so a vertical rule separates the panes.
pub fn divider(buf: &mut Buffer, theme: &Theme, master: Rect, detail: Rect) {
    if theme.is_tonal() || detail.x <= master.right() {
        return;
    }
    let x = master.right() + (detail.x - master.right()) / 2;
    for y in master.y..master.bottom() {
        buf.set_string(x, y, theme.glyphs.vline, theme.rule);
    }
}

/// One-column scrollbar in `track` for `total` rows of which `shown` are
/// visible. Draws nothing when every row fits.
pub fn scrollbar(buf: &mut Buffer, theme: &Theme, track: Rect, total: usize, shown: Range<usize>) {
    let height = usize::from(track.height);
    let hidden = total.saturating_sub(shown.len());
    if track.width == 0 || height == 0 || hidden == 0 {
        return;
    }
    let thumb = (shown.len() * height).div_ceil(total).clamp(1, height);
    let top = (shown.start.min(hidden) * (height - thumb) + hidden / 2) / hidden;
    let mut clear = theme
        .surface
        .remove_modifier(ratatui::style::Modifier::REVERSED | ratatui::style::Modifier::BOLD);
    if !theme.is_tonal() {
        clear = clear.bg(ratatui::style::Color::Reset);
    }
    for (index, y) in (track.y..track.bottom()).enumerate() {
        let (glyph, style) = if (top..top + thumb).contains(&index) {
            (theme.glyphs.thumb, clear.patch(theme.subtle))
        } else {
            (theme.glyphs.vline, clear.patch(theme.rule))
        };
        buf.set_string(track.x, y, glyph, style);
    }
}

/// A borderless panel: a surface in tonal modes, an optional title row with
/// a hairline under it, and one row of padding above and below.
#[derive(Debug, Clone)]
pub struct Panel<'a> {
    pub theme: &'a Theme,
    pub title: Option<&'a str>,
    /// Right-aligned beside the title (a count, a spinner).
    pub meta: Option<Span<'static>>,
    pub focused: bool,
}

impl Panel<'_> {
    /// Paint the panel and return the content band: full panel width (the
    /// content gutter is 2 columns), rows between the title and the padding.
    pub fn render(self, area: Rect, buf: &mut Buffer) -> Rect {
        let theme = self.theme;
        buf.set_style(area, theme.surface);
        if area.height < 3 || area.width < 6 {
            return Rect { height: 0, ..area };
        }
        let mut top = area.y + 1;
        if let Some(title) = self.title {
            let (bar, style): (Style, Style) = if self.focused {
                (theme.accent, theme.title)
            } else {
                (theme.rule, theme.subtle)
            };
            let inner = usize::from(area.width.saturating_sub(4));
            let shown_meta = self.meta.as_ref().map(|meta| {
                let text = truncate(&meta.content, inner, theme.glyphs.ellipsis);
                let cols = display_width(&text);
                (Span::styled(text, meta.style), cols)
            });
            let meta_cols = shown_meta.as_ref().map_or(0, |(_, cols)| *cols);
            let room = if meta_cols > 0 {
                inner.saturating_sub(meta_cols.saturating_add(1))
            } else {
                inner
            };
            buf.set_string(area.x, top, theme.glyphs.bar, bar);
            let title = truncate(title, room, theme.glyphs.ellipsis);
            buf.set_stringn(area.x + 2, top, title, room, style);
            if let Some((meta, cols)) = &shown_meta {
                let cols_u16 = u16::try_from(*cols).unwrap_or(0);
                let x = area.right().saturating_sub(2).saturating_sub(cols_u16);
                buf.set_span(x, top, meta, cols_u16);
            }
            let rule = theme.glyphs.rule.repeat(usize::from(area.width - 4));
            buf.set_string(area.x + 2, top + 1, rule, theme.rule);
            top += 2;
        }
        Rect {
            x: area.x,
            y: top,
            width: area.width,
            height: area.bottom().saturating_sub(top + 1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_switches_at_108_columns_with_a_gutter() {
        assert!(matches!(
            PaneLayout::for_area(Rect::new(0, 0, 107, 20)),
            PaneLayout::One(_)
        ));
        let PaneLayout::Two { master, detail } = PaneLayout::for_area(Rect::new(0, 0, 120, 20))
        else {
            panic!("expected two panes");
        };
        assert_eq!(master.width + GUTTER + detail.width, 120);
        assert_eq!(detail.right(), 120);
        assert!(master.width < detail.width);
    }

    #[test]
    fn column_caps_and_centers_wide_screens() {
        assert_eq!(column(Rect::new(0, 0, 120, 10)), Rect::new(0, 0, 120, 10));
        assert_eq!(column(Rect::new(0, 0, 200, 10)), Rect::new(28, 0, 144, 10));
    }

    #[test]
    fn centered_never_exceeds_the_screen() {
        let screen = Rect::new(0, 0, 40, 10);
        assert_eq!(centered(screen, 100, 100), screen);
    }

    #[test]
    fn scrollbar_thumb_tracks_the_window_and_hides_when_all_fit() {
        let theme = Theme::new(crate::theme::UiEnv::default());
        let column = |shown: Range<usize>| {
            let track = Rect::new(0, 0, 1, 10);
            let mut buf = Buffer::empty(track);
            scrollbar(&mut buf, &theme, track, 40, shown);
            (0..10)
                .map(|y| buf[(0, y)].symbol().to_owned())
                .collect::<Vec<_>>()
        };
        let thumb = theme.glyphs.thumb;
        let top = column(0..10);
        assert_eq!(top[0], thumb);
        assert_ne!(top[9], thumb);
        let bottom = column(30..40);
        assert_eq!(bottom[9], thumb);
        assert_ne!(bottom[0], thumb);
        assert_eq!(top.iter().filter(|s| *s == thumb).count(), 3);
        let track = Rect::new(0, 0, 1, 10);
        let mut buf = Buffer::empty(track);
        scrollbar(&mut buf, &theme, track, 5, 0..5);
        assert!((0..10).all(|y| buf[(0, y)].symbol() == " "));
    }

    #[test]
    fn narrow_panel_clips_long_meta_inside_its_bounds() {
        let theme = Theme::new(crate::theme::UiEnv::default());
        let mut buf = Buffer::empty(Rect::new(0, 0, 30, 6));
        let panel_area = Rect::new(5, 0, 14, 6);
        Panel {
            theme: &theme,
            title: Some("Approvals"),
            meta: Some(Span::raw("非常に長いメタ文字列-overflowing-meta")),
            focused: true,
        }
        .render(panel_area, &mut buf);
        for x in (0..panel_area.x).chain(panel_area.right()..30) {
            assert_eq!(buf[(x, 1)].symbol(), " ", "meta spilled at col {x}");
        }
        assert_eq!(buf[(panel_area.x, 1)].symbol(), theme.glyphs.bar);
    }
}
