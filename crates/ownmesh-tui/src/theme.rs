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
    /// Panels.
    pub surface: Style,
    /// Modals, cards, and tiles.
    pub elevated: Style,
    /// Sunken wells: technical detail and text inputs.
    pub well: Style,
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
    /// Dialog borders: crisper than a hairline, quieter than text.
    pub frame: Style,
    /// Patch for the selected row; span colors survive in tonal modes.
    pub selection: Style,
    /// The bar marking the selected row, drawn over `selection`.
    pub selection_bar: Style,
    /// A key drawn as a raised cap.
    pub keycap: Style,
    /// Patch that dims everything behind a modal.
    pub backdrop: Style,
    /// Text-input cursor cell.
    pub cursor: Style,
    /// Status chips: tone text on a matching tint.
    pub chips: Chips,
    /// Text drawn on a solid tone pill.
    on_tone: Style,
}

/// Chip styles per tone (tinted in tonal modes, bold tone text otherwise).
#[derive(Debug, Clone, Copy)]
pub struct Chips {
    pub ok: Style,
    pub warn: Style,
    pub err: Style,
    pub muted: Style,
    pub accent: Style,
}

/// Raw palette for one tonal color mode.
struct Palette {
    canvas: Color,
    surface: Color,
    elevated: Color,
    highlight: Color,
    keycap: Color,
    rule: Color,
    frame: Color,
    text: Color,
    subtle: Color,
    muted: Color,
    accent: Color,
    ok: Color,
    warn: Color,
    err: Color,
    shade: Color,
    faint: Color,
    /// Chip backgrounds: ok, warn, err, muted, accent.
    tints: [Color; 5],
}

/// Warm-neutral carbon with a peach accent and cool semantic tones.
const TRUE_COLOR: Palette = Palette {
    canvas: Color::Rgb(11, 12, 15),
    surface: Color::Rgb(18, 19, 24),
    elevated: Color::Rgb(26, 28, 35),
    highlight: Color::Rgb(36, 39, 49),
    keycap: Color::Rgb(46, 49, 61),
    rule: Color::Rgb(42, 45, 56),
    frame: Color::Rgb(66, 70, 84),
    text: Color::Rgb(239, 239, 241),
    subtle: Color::Rgb(155, 161, 176),
    muted: Color::Rgb(100, 106, 120),
    accent: Color::Rgb(250, 178, 131),
    ok: Color::Rgb(127, 216, 164),
    warn: Color::Rgb(232, 194, 122),
    err: Color::Rgb(236, 122, 132),
    shade: Color::Rgb(6, 7, 9),
    faint: Color::Rgb(52, 56, 66),
    tints: [
        Color::Rgb(25, 45, 36),
        Color::Rgb(48, 40, 22),
        Color::Rgb(52, 28, 33),
        Color::Rgb(48, 52, 65),
        Color::Rgb(52, 37, 28),
    ],
};

/// The 256-color cube has no dark warm tints, so chips sit on neutral grey.
const ANSI_256: Palette = Palette {
    canvas: Color::Indexed(232),
    surface: Color::Indexed(233),
    elevated: Color::Indexed(234),
    highlight: Color::Indexed(235),
    keycap: Color::Indexed(236),
    rule: Color::Indexed(237),
    frame: Color::Indexed(240),
    text: Color::Indexed(255),
    subtle: Color::Indexed(248),
    muted: Color::Indexed(243),
    accent: Color::Indexed(216),
    ok: Color::Indexed(115),
    warn: Color::Indexed(222),
    err: Color::Indexed(210),
    shade: Color::Indexed(16),
    faint: Color::Indexed(238),
    tints: [Color::Indexed(236); 5],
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
        let bold = Modifier::BOLD;
        let chip = |tone, tint| fg(tone).bg(tint).add_modifier(bold);
        Self {
            env,
            glyphs,
            canvas: Style::default().bg(p.canvas).fg(p.text),
            surface: Style::default().bg(p.surface),
            elevated: Style::default().bg(p.elevated),
            well: Style::default().bg(p.canvas),
            text: fg(p.text),
            subtle: fg(p.subtle),
            muted: fg(p.muted),
            title: fg(p.text).add_modifier(bold),
            accent: fg(p.accent),
            ok: fg(p.ok),
            warn: fg(p.warn),
            err: fg(p.err),
            rule: fg(p.rule),
            frame: fg(p.frame),
            // The tint and the bar mark the row; text keeps its own weight.
            selection: Style::default().bg(p.highlight),
            selection_bar: fg(p.accent),
            keycap: fg(p.text).bg(p.keycap).add_modifier(bold),
            backdrop: Style::default().fg(p.faint).bg(p.shade),
            cursor: Style::default().bg(p.accent).fg(p.canvas),
            chips: Chips {
                ok: chip(p.ok, p.tints[0]),
                warn: chip(p.warn, p.tints[1]),
                err: chip(p.err, p.tints[2]),
                muted: chip(p.subtle, p.tints[3]),
                accent: chip(p.accent, p.tints[4]),
            },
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
        let rule = fg(if high { Color::Gray } else { Color::DarkGray });
        Self {
            env,
            glyphs,
            canvas: Style::default(),
            surface: Style::default(),
            elevated: Style::default(),
            well: Style::default(),
            text: fg(text),
            subtle: fg(subtle),
            muted: fg(muted),
            title: fg(text).add_modifier(bold),
            accent: fg(accent).add_modifier(strong),
            ok: fg(ok).add_modifier(strong),
            warn: fg(warn).add_modifier(strong),
            err: fg(err).add_modifier(bold),
            rule,
            frame: rule,
            selection: if high {
                Style::default()
                    .fg(Color::Black)
                    .bg(accent)
                    .add_modifier(bold)
            } else {
                fg(accent).add_modifier(bold)
            },
            selection_bar: fg(if high { Color::Black } else { accent }),
            keycap: fg(text).add_modifier(bold),
            backdrop: fg(Color::DarkGray)
                .bg(Color::Reset)
                .remove_modifier(Modifier::REVERSED | bold),
            cursor: Style::default().add_modifier(Modifier::REVERSED),
            chips: Chips {
                ok: fg(ok).add_modifier(bold),
                warn: fg(warn).add_modifier(bold),
                err: fg(err).add_modifier(bold),
                muted: fg(muted).add_modifier(bold),
                accent: fg(accent).add_modifier(bold),
            },
            on_tone: Style::default(),
        }
    }

    fn attributes_only(env: UiEnv, glyphs: &'static Glyphs) -> Self {
        let plain = Style::default();
        let bold = Modifier::BOLD;
        let dim = Modifier::DIM;
        Self {
            env,
            glyphs,
            canvas: plain,
            surface: plain,
            elevated: plain,
            well: plain,
            text: plain,
            subtle: plain,
            muted: plain.add_modifier(dim),
            title: plain.add_modifier(bold),
            accent: plain.add_modifier(bold),
            ok: plain,
            warn: plain.add_modifier(bold),
            err: plain.add_modifier(bold | Modifier::UNDERLINED),
            rule: plain.add_modifier(dim),
            frame: plain.add_modifier(dim),
            selection: plain.add_modifier(Modifier::REVERSED | bold),
            selection_bar: plain.add_modifier(bold),
            keycap: plain.add_modifier(bold),
            backdrop: plain
                .add_modifier(dim)
                .remove_modifier(Modifier::REVERSED | bold),
            cursor: plain.add_modifier(Modifier::REVERSED),
            chips: Chips {
                ok: plain.add_modifier(bold),
                warn: plain.add_modifier(bold),
                err: plain.add_modifier(bold | Modifier::UNDERLINED),
                muted: plain.add_modifier(bold | dim),
                accent: plain.add_modifier(bold),
            },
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
    fn tonal_layers_never_share_a_color() {
        for p in [&TRUE_COLOR, &ANSI_256] {
            let layers = [
                p.canvas,
                p.surface,
                p.elevated,
                p.highlight,
                p.keycap,
                p.rule,
                p.frame,
            ];
            for (index, layer) in layers.iter().enumerate() {
                assert!(!layers[index + 1..].contains(layer), "{layer:?}");
            }
            for tint in p.tints {
                assert_ne!(tint, p.highlight, "chip tint must stand off selection");
            }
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
            theme.backdrop,
            theme.cursor,
            theme.well,
            theme.frame,
            theme.keycap,
            theme.chips.ok,
            theme.chips.warn,
            theme.chips.err,
            theme.chips.muted,
            theme.chips.accent,
            theme.solid(theme.warn),
        ] {
            assert_eq!(style.fg, None);
            assert_eq!(style.bg, None);
        }
    }
}
