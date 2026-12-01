//! Reusable, theme-aware building blocks.
//!
//! Every widget measures text with [`crate::width`] and cuts with the theme's
//! ellipsis, so nothing ever writes past its area. Colors come only from the
//! [`Theme`]; widgets never construct one.

mod bars;
mod doc;
mod modal;
mod panes;

pub use bars::{KeyHintBar, StatusBar};
pub use doc::{layout, render_rows, window, Block};
pub use modal::Modal;
pub use panes::{centered, column, divider, PaneLayout, Panel};

use crate::theme::Theme;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;

/// Semantic tone shared by badges, marks, headlines, and notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Ok,
    Warn,
    Err,
    Muted,
}

impl Tone {
    #[must_use]
    pub fn style(self, theme: &Theme) -> Style {
        match self {
            Self::Ok => theme.ok,
            Self::Warn => theme.warn,
            Self::Err => theme.err,
            Self::Muted => theme.muted,
        }
    }

    /// Checklist mark: done, attention, failed, or not yet known.
    #[must_use]
    pub fn mark(self, theme: &Theme) -> &'static str {
        match self {
            Self::Ok => theme.glyphs.done,
            Self::Warn => theme.glyphs.attention,
            Self::Err => theme.glyphs.failed,
            Self::Muted => theme.glyphs.pending,
        }
    }
}

/// Compact status label: a quiet chip on tonal surfaces, bold tone text in
/// flat modes, `[LABEL]` in ASCII mode.
#[derive(Debug, Clone, Copy)]
pub struct Badge<'a> {
    pub label: &'a str,
    pub tone: Tone,
}

impl<'a> Badge<'a> {
    #[must_use]
    pub fn new(label: &'a str, tone: Tone) -> Self {
        Self { label, tone }
    }

    #[must_use]
    pub fn span(self, theme: &Theme) -> Span<'static> {
        let style = self.tone.style(theme).add_modifier(Modifier::BOLD);
        if theme.env.ascii {
            Span::styled(format!("[{}]", self.label), style)
        } else if theme.is_tonal() {
            Span::styled(format!(" {} ", self.label), style.patch(theme.elevated))
        } else {
            Span::styled(self.label.to_owned(), style)
        }
    }
}

/// Loading indicator; static under reduced motion.
#[derive(Debug, Clone, Copy)]
pub struct Spinner {
    pub frame: usize,
}

impl Spinner {
    #[must_use]
    pub fn symbol(self, theme: &Theme) -> &'static str {
        let frames = theme.glyphs.spinner;
        if theme.env.reduced_motion || frames.is_empty() {
            theme.glyphs.still
        } else {
            frames[self.frame % frames.len()]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{ColorMode, UiEnv};

    #[test]
    fn spinner_is_still_under_reduced_motion() {
        let calm = Theme::new(UiEnv {
            reduced_motion: true,
            ..UiEnv::default()
        });
        let a = Spinner { frame: 0 }.symbol(&calm);
        let b = Spinner { frame: 3 }.symbol(&calm);
        assert_eq!(a, b);
        let lively = Theme::new(UiEnv::default());
        assert_ne!(
            Spinner { frame: 0 }.symbol(&lively),
            Spinner { frame: 1 }.symbol(&lively)
        );
    }

    #[test]
    fn badges_are_chips_when_tonal_and_plain_otherwise() {
        let ascii = Theme::new(UiEnv {
            ascii: true,
            ..UiEnv::default()
        });
        assert_eq!(Badge::new("OK", Tone::Ok).span(&ascii).content, "[OK]");
        let tonal = Theme::new(UiEnv::default());
        assert_eq!(Badge::new("OK", Tone::Ok).span(&tonal).content, " OK ");
        let flat = Theme::new(UiEnv {
            color: ColorMode::Ansi16,
            ..UiEnv::default()
        });
        assert_eq!(Badge::new("OK", Tone::Ok).span(&flat).content, "OK");
    }
}
