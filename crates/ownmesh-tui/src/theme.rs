//! Semantic theme: five color modes, Unicode/ASCII glyphs, reduced motion.
//!
//! The environment is read exactly once at startup into [`UiEnv`]; rendering
//! never consults `std::env`, which keeps every mode testable side by side.
//!
//! `TrueColor` and 256-color modes are *tonal*: the canvas, panels, and modals
//! are painted as calm surfaces. The other modes are *flat*: they never paint
//! a background and draw structure with rules and bars instead. Every color
//! in the UI comes from here; `NoColor` styles carry attributes only.

use ratatui::style::{Color, Modifier, Style};

mod glyphs;

pub use glyphs::{ascii_fold, Glyphs};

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
    /// `OWNMESH_ASCII=1`: ASCII glyphs only.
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

/// Semantic styles plus glyphs for one [`UiEnv`].
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub env: UiEnv,
    pub glyphs: &'static Glyphs,
    /// Whole-screen fill (tonal modes only).
    pub canvas: Style,
    /// Panels and the header/footer bars.
    pub surface: Style,
    /// Modals, tiles, chips, and the selected row.
    pub elevated: Style,
    pub text: Style,
    pub subtle: Style,
    pub muted: Style,
    pub title: Style,
    pub accent: Style,
    pub ok: Style,
    pub warn: Style,
    pub err: Style,
    /// Hairlines and dividers.
    pub rule: Style,
    /// Patch for the selected row; span colors survive in tonal modes.
    pub selection: Style,
    /// The bar marking the selected row, drawn over `selection`.
    pub selection_bar: Style,
    pub key: Style,
    /// Patch that dims everything behind a modal.
    pub backdrop: Style,
    /// Text-input cursor cell.
    pub cursor: Style,
    /// Text-input field.
    pub field: Style,
    /// Text drawn on a solid tone pill.
    on_tone: Style,
}

/// Raw palette for one color mode.
struct Palette {
    canvas: Color,
    surface: Color,
    elevated: Color,
    rule: Color,
    highlight: Color,
    text: Color,
    subtle: Color,
    muted: Color,
    accent: Color,
    ok: Color,
    warn: Color,
    err: Color,
    shade: Color,
    faint: Color,
}

const TRUE_COLOR: Palette = Palette {
    canvas: Color::Rgb(14, 16, 21),
    surface: Color::Rgb(21, 24, 33),
    elevated: Color::Rgb(29, 34, 48),
    rule: Color::Rgb(40, 46, 63),
    highlight: Color::Rgb(39, 46, 66),
    text: Color::Rgb(230, 234, 242),
    subtle: Color::Rgb(160, 168, 189),
    muted: Color::Rgb(104, 112, 134),
    accent: Color::Rgb(122, 162, 247),
    ok: Color::Rgb(158, 206, 106),
    warn: Color::Rgb(224, 175, 104),
    err: Color::Rgb(247, 118, 142),
    shade: Color::Rgb(9, 10, 14),
    faint: Color::Rgb(58, 64, 82),
};

const ANSI_256: Palette = Palette {
    canvas: Color::Indexed(233),
    surface: Color::Indexed(234),
    elevated: Color::Indexed(235),
    rule: Color::Indexed(238),
    highlight: Color::Indexed(237),
    text: Color::Indexed(254),
    subtle: Color::Indexed(248),
    muted: Color::Indexed(243),
    accent: Color::Indexed(111),
    ok: Color::Indexed(150),
    warn: Color::Indexed(179),
    err: Color::Indexed(204),
    shade: Color::Indexed(232),
    faint: Color::Indexed(239),
};

impl Theme {
    #[must_use]
    pub fn new(env: UiEnv) -> Self {
        let glyphs = if env.ascii {
            &Glyphs::ASCII
        } else {
            &Glyphs::UNICODE
        };
        match env.color {
            ColorMode::TrueColor => Self::tonal(env, glyphs, &TRUE_COLOR),
            ColorMode::Ansi256 => Self::tonal(env, glyphs, &ANSI_256),
            ColorMode::Ansi16 => Self::flat(env, glyphs, false),
            ColorMode::HighContrast => Self::flat(env, glyphs, true),
            ColorMode::NoColor => Self::attributes_only(env, glyphs),
        }
    }

    /// True when surfaces are painted; flat modes draw rules instead.
    #[must_use]
    pub fn is_tonal(&self) -> bool {
        matches!(self.env.color, ColorMode::TrueColor | ColorMode::Ansi256)
    }

    /// A solid pill in `tone` for urgent badges.
    #[must_use]
    pub fn solid(&self, tone: Style) -> Style {
        match (tone.fg, self.env.color) {
            (Some(color), ColorMode::TrueColor | ColorMode::Ansi256) => {
                self.on_tone.bg(color).add_modifier(Modifier::BOLD)
            }
            _ => tone.add_modifier(Modifier::REVERSED | Modifier::BOLD),
        }
    }

    fn tonal(env: UiEnv, glyphs: &'static Glyphs, p: &Palette) -> Self {
        let fg = |color| Style::default().fg(color);
        Self {
            env,
            glyphs,
            canvas: Style::default().bg(p.canvas).fg(p.text),
            surface: Style::default().bg(p.surface),
            elevated: Style::default().bg(p.elevated),
            text: fg(p.text),
            subtle: fg(p.subtle),
            muted: fg(p.muted),
            title: fg(p.text).add_modifier(Modifier::BOLD),
            accent: fg(p.accent),
            ok: fg(p.ok),
            warn: fg(p.warn),
            err: fg(p.err),
            rule: fg(p.rule),
            selection: Style::default()
                .bg(p.highlight)
                .add_modifier(Modifier::BOLD),
            selection_bar: fg(p.accent),
            key: fg(p.text).add_modifier(Modifier::BOLD),
            backdrop: Style::default().fg(p.faint).bg(p.shade),
            cursor: Style::default().bg(p.accent).fg(p.canvas),
            field: Style::default().bg(p.surface),
            on_tone: fg(p.canvas),
        }
    }

    fn flat(env: UiEnv, glyphs: &'static Glyphs, high: bool) -> Self {
        let fg = |color| Style::default().fg(color);
        let bold = Modifier::BOLD;
        let (text, subtle, muted, accent) = if high {
            (Color::White, Color::White, Color::Gray, Color::LightCyan)
        } else {
            (Color::Reset, Color::Reset, Color::DarkGray, Color::Cyan)
        };
        let [ok, warn, err] = if high {
            [Color::LightGreen, Color::LightYellow, Color::LightRed]
        } else {
            [Color::Green, Color::Yellow, Color::Red]
        };
        let strong = if high { bold } else { Modifier::empty() };
        Self {
            env,
            glyphs,
            canvas: Style::default(),
            surface: Style::default(),
            elevated: Style::default(),
            text: fg(text),
            subtle: fg(subtle),
            muted: fg(muted),
            title: fg(text).add_modifier(bold),
            accent: fg(accent).add_modifier(strong),
            ok: fg(ok).add_modifier(strong),
            warn: fg(warn).add_modifier(strong),
            err: fg(err).add_modifier(bold),
            rule: fg(if high { Color::Gray } else { Color::DarkGray }),
            selection: if high {
                Style::default()
                    .fg(Color::Black)
                    .bg(accent)
                    .add_modifier(bold)
            } else {
                fg(accent).add_modifier(bold)
            },
            selection_bar: fg(if high { Color::Black } else { accent }),
            key: fg(text).add_modifier(bold),
            backdrop: fg(Color::DarkGray),
            cursor: Style::default().add_modifier(Modifier::REVERSED),
            field: Style::default().add_modifier(Modifier::UNDERLINED),
            on_tone: Style::default(),
        }
    }

    fn attributes_only(env: UiEnv, glyphs: &'static Glyphs) -> Self {
        let plain = Style::default();
        let bold = Modifier::BOLD;
        Self {
            env,
            glyphs,
            canvas: plain,
            surface: plain,
            elevated: plain,
            text: plain,
            subtle: plain,
            muted: plain.add_modifier(Modifier::DIM),
            title: plain.add_modifier(bold),
            accent: plain.add_modifier(bold),
            ok: plain,
            warn: plain.add_modifier(bold),
            err: plain.add_modifier(bold | Modifier::UNDERLINED),
            rule: plain.add_modifier(Modifier::DIM),
            selection: plain.add_modifier(Modifier::REVERSED | bold),
            selection_bar: plain.add_modifier(bold),
            key: plain.add_modifier(bold),
            backdrop: plain.add_modifier(Modifier::DIM),
            cursor: plain.add_modifier(Modifier::REVERSED),
            field: plain.add_modifier(Modifier::UNDERLINED),
            on_tone: plain,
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
        assert_eq!(theme.glyphs.bar, "|");
        assert!(theme.glyphs.spinner.iter().all(|f| f.is_ascii()));
        assert!(!Theme::new(UiEnv::default()).glyphs.online.is_ascii());
    }

    #[test]
    fn every_mode_builds_distinct_selection_and_text() {
        for color in ColorMode::ALL {
            let theme = Theme::new(UiEnv {
                color,
                ..UiEnv::default()
            });
            assert_ne!(theme.selection, theme.text, "{color:?}");
            assert_eq!(
                theme.is_tonal(),
                theme.canvas.bg.is_some(),
                "only tonal modes paint the canvas: {color:?}"
            );
        }
    }

    #[test]
    fn no_color_theme_sets_no_colors() {
        let theme = Theme::new(UiEnv {
            color: ColorMode::NoColor,
            ..UiEnv::default()
        });
        for style in [
            theme.canvas,
            theme.surface,
            theme.elevated,
            theme.text,
            theme.subtle,
            theme.muted,
            theme.title,
            theme.accent,
            theme.ok,
            theme.warn,
            theme.err,
            theme.rule,
            theme.selection,
            theme.selection_bar,
            theme.key,
            theme.backdrop,
            theme.cursor,
            theme.field,
            theme.solid(theme.warn),
        ] {
            assert_eq!(style.fg, None);
            assert_eq!(style.bg, None);
        }
    }
}
