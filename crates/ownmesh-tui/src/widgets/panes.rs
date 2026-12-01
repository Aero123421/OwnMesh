//! Area-level layout: the centered content column, the responsive
//! master/detail split, and borderless panels.

use crate::theme::Theme;
use crate::width::{display_width, truncate};
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::Style;
use ratatui::text::Span;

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
            let meta_cols = self.meta.as_ref().map_or(0, |m| display_width(&m.content));
            let room = usize::from(area.width - 4).saturating_sub(meta_cols + 1);
            buf.set_string(area.x, top, theme.glyphs.bar, bar);
            let title = truncate(title, room, theme.glyphs.ellipsis);
            buf.set_string(area.x + 2, top, title, style);
            if let Some(meta) = &self.meta {
                let cols = u16::try_from(meta_cols).unwrap_or(0);
                buf.set_span(area.right().saturating_sub(2 + cols), top, meta, cols);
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
}
