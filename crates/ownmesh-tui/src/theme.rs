//! Semantic theme: five color modes, rounded/ASCII glyphs, reduced motion.
//!
//! The environment is read exactly once at startup into [`UiEnv`]; rendering
//! never consults `std::env`, which keeps every mode testable side by side.

use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border;

/// Color depth or accessibility mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorMode {
    #[default]
    TrueColor,
    Ansi256,
    Ansi16,
    /// Attributes only (bold / dim / reverse), per `NO_COLOR`.
    NoColor,
    HighContrast,
}

impl ColorMode {
    /// Every mode (render tests cover each one).
    #[cfg(test)]
    pub const ALL: [Self; 5] = [
        Self::TrueColor,
        Self::Ansi256,
        Self::Ansi16,
        Self::NoColor,
        Self::HighContrast,
    ];
}

/// Display preferences resolved from the environment once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UiEnv {
    pub color: ColorMode,
    /// `OWNMESH_ASCII=1`: ASCII borders and glyphs only.
    pub ascii: bool,
    /// `OWNMESH_REDUCED_MOTION=1`: no spinner animation.
    pub reduced_motion: bool,
}

fn truthy(value: Option<String>) -> bool {
    value.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

impl UiEnv {
    /// Resolve from an environment lookup (`NO_COLOR`, `OWNMESH_COLOR`,
    /// `COLORTERM`, `OWNMESH_ASCII`, `OWNMESH_NO_UNICODE`,
    /// `OWNMESH_REDUCED_MOTION`).
    #[must_use]
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self {
            color: color_from_lookup(&lookup),
            ascii: truthy(lookup("OWNMESH_ASCII")) || lookup("OWNMESH_NO_UNICODE").is_some(),
            reduced_motion: truthy(lookup("OWNMESH_REDUCED_MOTION")),
        }
    }

    /// Resolve from the process environment.
    #[must_use]
    pub fn detect() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }
}

fn color_from_lookup(lookup: &impl Fn(&str) -> Option<String>) -> ColorMode {
    // no-color.org: present and non-empty disables color regardless of value.
    if lookup("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return ColorMode::NoColor;
    }
    if let Some(value) = lookup("OWNMESH_COLOR") {
        match value.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "no" | "0" => return ColorMode::NoColor,
            "16" => return ColorMode::Ansi16,
            "256" => return ColorMode::Ansi256,
            "high" | "hc" | "high-contrast" => return ColorMode::HighContrast,
            "true" | "truecolor" | "24bit" => return ColorMode::TrueColor,
            _ => {}
        }
    }
    let colorterm = lookup("COLORTERM").unwrap_or_default();
    if colorterm.eq_ignore_ascii_case("truecolor") || colorterm.eq_ignore_ascii_case("24bit") {
        ColorMode::TrueColor
    } else {
        ColorMode::Ansi256
    }
}

/// Glyph set: Unicode with rounded borders, or plain ASCII.
#[derive(Debug, Clone, Copy)]
pub struct Glyphs {
    pub border: border::Set<'static>,
    pub dot: &'static str,
    pub ellipsis: &'static str,
    pub separator: &'static str,
    pub pointer: &'static str,
    pub spinner: &'static [&'static str],
    pub still: &'static str,
    pub up_down: &'static str,
}

const ASCII_BORDER: border::Set<'static> = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

impl Glyphs {
    const UNICODE: Self = Self {
        border: border::ROUNDED,
        dot: "●",
        ellipsis: "…",
        separator: " · ",
        pointer: "›",
        spinner: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
        still: "…",
        up_down: "↑↓",
    };
    const ASCII: Self = Self {
        border: ASCII_BORDER,
        dot: "*",
        ellipsis: "~",
        separator: " | ",
        pointer: ">",
        spinner: &["|", "/", "-", "\\"],
        still: "*",
        up_down: "j/k",
    };
}

/// Semantic styles plus glyphs for one [`UiEnv`].
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub env: UiEnv,
    pub glyphs: Glyphs,
    pub text: Style,
    pub muted: Style,
    pub title: Style,
    pub accent: Style,
    pub ok: Style,
    pub warn: Style,
    pub err: Style,
    pub selection: Style,
    pub border: Style,
    pub border_focus: Style,
    pub key: Style,
    pub tab_active: Style,
}

/// Raw palette for one color mode: text, muted, accent, ok, warn, err, border.
struct Palette([Color; 7]);

impl Theme {
    #[must_use]
    pub fn new(env: UiEnv) -> Self {
        let glyphs = if env.ascii {
            Glyphs::ASCII
        } else {
            Glyphs::UNICODE
        };
        let bold = Modifier::BOLD;
        match env.color {
            ColorMode::NoColor => Self {
                env,
                glyphs,
                text: Style::default(),
                muted: Style::default().add_modifier(Modifier::DIM),
                title: Style::default().add_modifier(bold),
                accent: Style::default().add_modifier(Modifier::UNDERLINED),
                ok: Style::default(),
                warn: Style::default().add_modifier(bold),
                err: Style::default().add_modifier(bold | Modifier::UNDERLINED),
                selection: Style::default().add_modifier(Modifier::REVERSED),
                border: Style::default(),
                border_focus: Style::default().add_modifier(bold),
                key: Style::default().add_modifier(bold),
                tab_active: Style::default().add_modifier(Modifier::REVERSED | bold),
            },
            mode => Self::colored(env, glyphs, &Self::palette(mode)),
        }
    }

    fn palette(mode: ColorMode) -> Palette {
        match mode {
            ColorMode::TrueColor => Palette([
                Color::Rgb(214, 214, 214),
                Color::Rgb(128, 128, 128),
                Color::Rgb(122, 162, 247),
                Color::Rgb(126, 170, 136),
                Color::Rgb(214, 176, 102),
                Color::Rgb(214, 112, 112),
                Color::Rgb(88, 88, 88),
            ]),
            ColorMode::Ansi256 => Palette([
                Color::Indexed(252),
                Color::Indexed(244),
                Color::Indexed(111),
                Color::Indexed(108),
                Color::Indexed(179),
                Color::Indexed(167),
                Color::Indexed(240),
            ]),
            ColorMode::HighContrast => Palette([
                Color::White,
                Color::Gray,
                Color::LightCyan,
                Color::LightGreen,
                Color::LightYellow,
                Color::LightRed,
                Color::White,
            ]),
            ColorMode::Ansi16 | ColorMode::NoColor => Palette([
                Color::Reset,
                Color::DarkGray,
                Color::Cyan,
                Color::Green,
                Color::Yellow,
                Color::Red,
                Color::DarkGray,
            ]),
        }
    }

    fn colored(env: UiEnv, glyphs: Glyphs, palette: &Palette) -> Self {
        let [text, muted, accent, ok, warn, err, border] = palette.0;
        let strong = if env.color == ColorMode::HighContrast {
            Modifier::BOLD
        } else {
            Modifier::empty()
        };
        Self {
            env,
            glyphs,
            text: Style::default().fg(text),
            muted: Style::default().fg(muted),
            title: Style::default().fg(text).add_modifier(Modifier::BOLD),
            accent: Style::default().fg(accent).add_modifier(strong),
            ok: Style::default().fg(ok).add_modifier(strong),
            warn: Style::default().fg(warn).add_modifier(strong),
            err: Style::default().fg(err).add_modifier(Modifier::BOLD),
            selection: Style::default()
                .fg(Color::Black)
                .bg(accent)
                .add_modifier(Modifier::BOLD),
            border: Style::default().fg(border),
            border_focus: Style::default().fg(accent),
            key: Style::default().fg(accent).add_modifier(Modifier::BOLD),
            tab_active: Style::default()
                .fg(Color::Black)
                .bg(accent)
                .add_modifier(Modifier::BOLD),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> UiEnv {
        let owned: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        UiEnv::from_lookup(move |key| owned.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone()))
    }

    #[test]
    fn no_color_wins_and_empty_value_is_ignored() {
        assert_eq!(
            env(&[("NO_COLOR", "1"), ("OWNMESH_COLOR", "true")]).color,
            ColorMode::NoColor
        );
        assert_eq!(env(&[("NO_COLOR", "")]).color, ColorMode::Ansi256);
        assert_eq!(
            env(&[("OWNMESH_COLOR", "hc")]).color,
            ColorMode::HighContrast
        );
        assert_eq!(env(&[("OWNMESH_COLOR", "16")]).color, ColorMode::Ansi16);
        assert_eq!(
            env(&[("COLORTERM", "truecolor")]).color,
            ColorMode::TrueColor
        );
    }

    #[test]
    fn ascii_and_reduced_motion_flags() {
        let e = env(&[("OWNMESH_ASCII", "1"), ("OWNMESH_REDUCED_MOTION", "yes")]);
        assert!(e.ascii && e.reduced_motion);
        let theme = Theme::new(e);
        assert_eq!(theme.glyphs.border.top_left, "+");
        assert!(theme.glyphs.spinner.iter().all(|f| f.is_ascii()));
        assert!(!Theme::new(UiEnv::default()).glyphs.dot.is_ascii());
    }

    #[test]
    fn every_mode_builds_distinct_selection_and_text() {
        for color in ColorMode::ALL {
            let theme = Theme::new(UiEnv {
                color,
                ..UiEnv::default()
            });
            assert_ne!(theme.selection, theme.text, "{color:?}");
        }
    }

    #[test]
    fn no_color_theme_sets_no_colors() {
        let theme = Theme::new(UiEnv {
            color: ColorMode::NoColor,
            ..UiEnv::default()
        });
        for style in [
            theme.text,
            theme.accent,
            theme.ok,
            theme.warn,
            theme.err,
            theme.selection,
        ] {
            assert_eq!(style.fg, None);
            assert_eq!(style.bg, None);
        }
    }
}
