//! Reusable, theme-aware building blocks.
//!
//! Every widget measures text with [`crate::width`] and cuts with the theme's
//! ellipsis, so nothing ever writes past its area.

mod bars;
mod panes;

pub use bars::{KeyHintBar, StatusBar, Toast};
pub use panes::{centered, ActionCard, ConfirmModal, Modal, PaneLayout, SplitPane};

use crate::theme::Theme;
use ratatui::style::{Modifier, Style};
use ratatui::text::Span;

/// Semantic tone shared by badges and toasts.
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
}

/// Compact status label such as ` PENDING `, drawn reversed in its tone.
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

    /// The badge as one styled span (`[LABEL]` in ASCII mode).
    #[must_use]
    pub fn span(self, theme: &Theme) -> Span<'static> {
        if theme.env.ascii {
            return Span::styled(format!("[{}]", self.label), self.tone.style(theme));
        }
        Span::styled(
            format!(" {} ", self.label),
            self.tone
                .style(theme)
                .add_modifier(Modifier::REVERSED | Modifier::BOLD),
        )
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
    use crate::theme::UiEnv;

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
    fn ascii_badges_use_brackets() {
        let theme = Theme::new(UiEnv {
            ascii: true,
            ..UiEnv::default()
        });
        assert_eq!(Badge::new("OK", Tone::Ok).span(&theme).content, "[OK]");
    }
}
