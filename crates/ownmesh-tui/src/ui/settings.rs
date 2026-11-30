//! Settings plus the two honest "no source here" views (Activity, Passkeys).

use super::chrome::{field_line, preset_name};
use crate::i18n::{t, Lang, Msg};
use crate::state::{ActivityState, AppState, PasskeysState, SettingsRow};
use crate::theme::ColorMode;
use crate::widgets::{Badge, PaneLayout, Spinner, SplitPane, Tone};
use ratatui::layout::Rect;
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

const LABEL_COLS: usize = 18;

fn preset_description(preset: ownmesh_policy::AccessPreset) -> Msg {
    use ownmesh_policy::AccessPreset as P;
    match preset {
        P::WorkspaceOnly => Msg::PresetWorkspaceOnlyDesc,
        P::Recommended => Msg::PresetRecommendedDesc,
        P::Developer => Msg::PresetDeveloperDesc,
        P::FullUserAccess => Msg::PresetFullUserDesc,
        P::FullAccess => Msg::PresetFullAccessDesc,
        P::Custom => Msg::PresetCustomDesc,
    }
}

fn color_name(mode: ColorMode) -> Msg {
    match mode {
        ColorMode::TrueColor => Msg::ColorTrue,
        ColorMode::Ansi256 => Msg::Color256,
        ColorMode::Ansi16 => Msg::Color16,
        ColorMode::NoColor => Msg::ColorNone,
        ColorMode::HighContrast => Msg::ColorHigh,
    }
}

fn rows(state: &AppState) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang = state.lang;
    let cursor = state.settings.cursor;
    let preset = state.effective_preset().map_or_else(
        || t(lang, Msg::Unknown).to_owned(),
        |p| t(lang, preset_name(p)).to_owned(),
    );
    let mut lines: Vec<Line<'static>> = SettingsRow::ALL
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let (label, value) = match row {
                SettingsRow::Language => {
                    (t(lang, Msg::SettingsLang), lang.native_name().to_owned())
                }
                SettingsRow::Preset => (t(lang, Msg::SettingsPreset), preset.clone()),
                SettingsRow::Save => (t(lang, Msg::SettingsSaveRow), save_status(state)),
            };
            let mut line = field_line(theme, label, &value, LABEL_COLS);
            let pointer = if index == cursor {
                theme.glyphs.pointer
            } else {
                " "
            };
            line.spans
                .insert(0, Span::styled(format!("{pointer} "), theme.accent));
            if index == cursor {
                for span in line.spans.iter_mut().skip(1) {
                    span.style = theme.selection;
                }
            }
            line
        })
        .collect();
    lines.push(Line::default());
    let env_note = format!("({})", t(lang, Msg::SettingsFromEnv));
    let borders = if theme.env.ascii {
        Msg::BordersAscii
    } else {
        Msg::BordersRounded
    };
    let motion = if theme.env.reduced_motion {
        Msg::Yes
    } else {
        Msg::No
    };
    for (label, value) in [
        (Msg::SettingsColor, color_name(theme.env.color)),
        (Msg::SettingsBorders, borders),
        (Msg::SettingsMotion, motion),
    ] {
        let mut line = field_line(theme, t(lang, label), t(lang, value), LABEL_COLS);
        line.spans.insert(0, Span::raw("  "));
        line.spans
            .push(Span::styled(format!(" {env_note}"), theme.muted));
        lines.push(line);
    }
    lines
}

fn save_status(state: &AppState) -> String {
    let lang = state.lang;
    if state.settings.saving.is_some() {
        let spin = Spinner {
            frame: state.spinner,
        }
        .symbol(&state.theme);
        return format!("{spin} {}", t(lang, Msg::SettingsSaving));
    }
    if state.baseline().is_none() {
        return t(lang, Msg::Unknown).to_owned();
    }
    if state.settings_dirty() {
        format!("* {}", t(lang, Msg::SettingsUnsaved))
    } else {
        t(lang, Msg::SettingsNoChanges).to_owned()
    }
}

fn explanation(state: &AppState) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang = state.lang;
    let mut lines = Vec::new();
    match SettingsRow::ALL.get(state.settings.cursor) {
        Some(SettingsRow::Language) => {
            for candidate in Lang::ALL {
                let style = if candidate == lang {
                    theme.accent.add_modifier(Modifier::BOLD)
                } else {
                    theme.text
                };
                lines.push(Line::styled(
                    format!("{} ({})", candidate.native_name(), candidate.bcp47()),
                    style,
                ));
            }
        }
        Some(SettingsRow::Preset) => {
            if let Some(preset) = state.effective_preset() {
                lines.push(Line::styled(
                    t(lang, preset_description(preset)),
                    theme.text,
                ));
            }
        }
        Some(SettingsRow::Save) | None => {}
    }
    if let Some(baseline) = state.baseline() {
        lines.push(Line::default());
        lines.push(field_line(
            theme,
            t(lang, Msg::SettingsRulesKept),
            &baseline.custom_rules.to_string(),
            26,
        ));
        let delegation = t(
            lang,
            if baseline.delegate_remote_mcp {
                Msg::Yes
            } else {
                Msg::No
            },
        );
        lines.push(field_line(
            theme,
            t(lang, Msg::SettingsRemoteMcp),
            delegation,
            26,
        ));
    } else {
        let detail = state.snapshot().and_then(|s| s.settings.as_ref().err());
        lines.push(Line::styled(t(lang, Msg::SettingsUnreadable), theme.err));
        if let Some(detail) = detail {
            lines.push(Line::styled(detail.as_str().to_owned(), theme.muted));
        }
    }
    if let Some(error) = &state.settings.error {
        lines.push(Line::default());
        lines.push(Line::from(vec![
            Badge::new(t(lang, Msg::SettingsNotSaved), Tone::Err).span(theme),
            Span::styled(format!(" {error}"), theme.err),
        ]));
    }
    lines
}

pub(super) fn draw_settings(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let title = t(state.lang, Msg::NavSettings);
    match PaneLayout::for_area(area) {
        PaneLayout::Two { master, detail } => {
            let inner = SplitPane {
                theme,
                title,
                focused: true,
            }
            .frame(master, frame.buffer_mut());
            frame.render_widget(Paragraph::new(rows(state)), inner);
            let inner = SplitPane {
                theme,
                title: t(state.lang, Msg::FieldDetail),
                focused: false,
            }
            .frame(detail, frame.buffer_mut());
            frame.render_widget(
                Paragraph::new(explanation(state)).wrap(Wrap { trim: false }),
                inner,
            );
        }
        PaneLayout::One(rect) => {
            let inner = SplitPane {
                theme,
                title,
                focused: true,
            }
            .frame(rect, frame.buffer_mut());
            let mut lines = rows(state);
            lines.push(Line::default());
            lines.extend(explanation(state));
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
        }
    }
}

fn message_view(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    title: Msg,
    lines: Vec<Line<'static>>,
) {
    let inner = SplitPane {
        theme: &state.theme,
        title: t(state.lang, title),
        focused: true,
    }
    .frame(area, frame.buffer_mut());
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

pub(super) fn draw_activity(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let (reason, hint) = match state.activity {
        ActivityState::NoLocalSource => (Msg::ActivityNoSource, Msg::ActivityHint),
    };
    let lines = vec![
        Line::styled(t(state.lang, reason), theme.text),
        Line::default(),
        Line::styled(t(state.lang, hint), theme.muted),
    ];
    message_view(frame, state, area, Msg::NavActivity, lines);
}

pub(super) fn draw_passkeys(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let lang = state.lang;
    let server = state
        .snapshot()
        .and_then(|s| s.server_url.as_deref())
        .map_or_else(
            || t(lang, Msg::ReadyNotConfigured).to_owned(),
            |url| crate::sanitize::SafeText::new(url).to_string(),
        );
    let reason = match state.passkeys {
        PasskeysState::NoListingApi => Msg::PasskeysNoList,
    };
    let lines = vec![
        Line::styled(t(lang, Msg::PasskeysUse), theme.text),
        Line::default(),
        Line::styled(t(lang, reason), theme.warn),
        Line::default(),
        field_line(theme, t(lang, Msg::FieldServer), &server, LABEL_COLS),
        Line::default(),
        Line::styled(t(lang, Msg::PasskeysHint), theme.muted),
    ];
    message_view(frame, state, area, Msg::NavPasskeys, lines);
}
