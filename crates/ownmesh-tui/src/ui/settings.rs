//! Settings plus the two honest "no source here" views (Activity, Passkeys).

use super::chrome::preset_name;
use crate::i18n::{t, Lang, Msg};
use crate::state::{ActivityState, AppState, PasskeysState, SettingsRow};
use crate::theme::ColorMode;
use crate::widgets::{divider, layout, render_rows, Block, PaneLayout, Panel, Spinner, Tone};
use crate::width::{display_width, pad_to_width};
use ratatui::layout::Rect;
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::Frame;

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

/// The editable rows, then what the environment decides.
fn rows(state: &AppState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let preset = state.effective_preset().map_or_else(
        || t(lang, Msg::Unknown).to_owned(),
        |p| t(lang, preset_name(p)).to_owned(),
    );
    let editable: Vec<(Msg, String)> = SettingsRow::ALL
        .iter()
        .map(|row| match row {
            SettingsRow::Language => (Msg::SettingsLang, lang.native_name().to_owned()),
            SettingsRow::Preset => (Msg::SettingsPreset, preset.clone()),
            SettingsRow::Save => (Msg::SettingsSaveRow, save_status(state)),
        })
        .collect();
    let label_cols = editable
        .iter()
        .map(|(label, _)| display_width(t(lang, *label)))
        .max()
        .unwrap_or(0)
        + 3;
    let mut blocks: Vec<Block> = editable
        .into_iter()
        .enumerate()
        .map(|(index, (label, value))| {
            let selected = index == state.settings.cursor;
            Block::Choice {
                line: Line::from(vec![
                    Span::styled(
                        pad_to_width(t(lang, label), label_cols, theme.glyphs.ellipsis),
                        theme.subtle,
                    ),
                    Span::styled(value, theme.text),
                ]),
                selected,
                hint: selected.then(|| Line::styled(theme.glyphs.enter, theme.accent)),
            }
        })
        .collect();
    blocks.extend([
        Block::Gap,
        Block::Section(t(lang, Msg::SettingsFromEnv).to_owned(), None),
    ]);
    let glyphs = if theme.env.ascii {
        Msg::GlyphsAscii
    } else {
        Msg::GlyphsUnicode
    };
    let motion = if theme.env.reduced_motion {
        Msg::Yes
    } else {
        Msg::No
    };
    for (label, value) in [
        (Msg::SettingsColor, color_name(theme.env.color)),
        (Msg::SettingsGlyphs, glyphs),
        (Msg::SettingsMotion, motion),
    ] {
        blocks.push(Block::Field(
            t(lang, label).to_owned(),
            Line::styled(t(lang, value), theme.text),
        ));
    }
    blocks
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

fn explanation(state: &AppState, include_error: bool) -> Vec<Block> {
    let theme = &state.theme;
    let lang = state.lang;
    let mut blocks = Vec::new();
    match SettingsRow::ALL.get(state.settings.cursor) {
        Some(SettingsRow::Language) => {
            for candidate in Lang::ALL {
                let (mark, mark_style, style) = if candidate == lang {
                    let strong = theme.accent.add_modifier(Modifier::BOLD);
                    (theme.glyphs.online, theme.accent, strong)
                } else {
                    (theme.glyphs.offline, theme.muted, theme.subtle)
                };
                blocks.push(Block::Text(Line::from(vec![
                    Span::styled(mark, mark_style),
                    Span::styled(format!(" {}", candidate.native_name()), style),
                    Span::styled(format!("  {}", candidate.bcp47()), theme.muted),
                ])));
            }
            blocks.push(Block::Gap);
        }
        Some(SettingsRow::Preset) => {
            if let Some(preset) = state.effective_preset() {
                blocks.extend([
                    Block::Text(Line::styled(
                        t(lang, preset_description(preset)),
                        theme.text,
                    )),
                    Block::Gap,
                ]);
            }
        }
        Some(SettingsRow::Save) | None => {}
    }
    if let Some(baseline) = state.baseline() {
        let delegation = if baseline.delegate_remote_mcp {
            Msg::Yes
        } else {
            Msg::No
        };
        blocks.extend([
            Block::Field(
                t(lang, Msg::SettingsRulesKept).to_owned(),
                Line::styled(baseline.custom_rules.to_string(), theme.text),
            ),
            Block::Field(
                t(lang, Msg::SettingsRemoteMcp).to_owned(),
                Line::styled(t(lang, delegation), theme.text),
            ),
        ]);
    } else {
        blocks.push(Block::Note(
            Tone::Err,
            t(lang, Msg::SettingsUnreadable).to_owned(),
        ));
        if let Some(detail) = state.snapshot().and_then(|s| s.settings.as_ref().err()) {
            blocks.extend([Block::Gap, Block::Inset(detail.to_string())]);
        }
    }
    if include_error {
        if let Some(error) = &state.settings.error {
            blocks.extend([
                Block::Gap,
                Block::Note(Tone::Err, t(lang, Msg::SettingsNotSaved).to_owned()),
                Block::Inset(error.to_string()),
            ]);
        }
    }
    blocks
}

fn panel(
    frame: &mut Frame<'_>,
    state: &AppState,
    area: Rect,
    title: &str,
    focused: bool,
    blocks: &[Block],
) {
    let theme = &state.theme;
    let band = Panel {
        theme,
        title: Some(title),
        meta: None,
        focused,
    }
    .render(area, frame.buffer_mut());
    let rows = layout(theme, blocks, usize::from(band.width.saturating_sub(4)));
    render_rows(frame.buffer_mut(), band, 2, &rows, theme);
}

pub(super) fn draw_settings(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let lang = state.lang;
    let title = t(lang, Msg::NavSettings);
    match PaneLayout::split(area, 50) {
        PaneLayout::Two { master, detail } => {
            let detail_title = format!(
                "{title} {} {}",
                state.theme.glyphs.pointer,
                t(lang, Msg::FieldDetail)
            );
            panel(frame, state, master, title, true, &rows(state));
            panel(
                frame,
                state,
                detail,
                &detail_title,
                false,
                &explanation(state, true),
            );
            divider(frame.buffer_mut(), &state.theme, master, detail);
        }
        PaneLayout::One(rect) => {
            let mut blocks = Vec::new();
            if let Some(error) = &state.settings.error {
                blocks.extend([
                    Block::Note(Tone::Err, t(lang, Msg::SettingsNotSaved).to_owned()),
                    Block::Inset(error.to_string()),
                    Block::Gap,
                ]);
            }
            blocks.extend(rows(state));
            blocks.extend([
                Block::Gap,
                Block::Section(t(lang, Msg::FieldDetail).to_owned(), None),
            ]);
            blocks.extend(explanation(state, false));
            panel(frame, state, rect, title, true, &blocks);
        }
    }
}

pub(super) fn draw_activity(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let (reason, hint) = match state.activity {
        ActivityState::NoLocalSource => (Msg::ActivityNoSource, Msg::ActivityHint),
    };
    let blocks = [
        Block::Note(Tone::Muted, t(state.lang, reason).to_owned()),
        Block::Gap,
        Block::Text(Line::styled(t(state.lang, hint), theme.muted)),
    ];
    panel(
        frame,
        state,
        area,
        t(state.lang, Msg::NavActivity),
        true,
        &blocks,
    );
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
    let blocks = [
        Block::Text(Line::styled(t(lang, Msg::PasskeysUse), theme.text)),
        Block::Gap,
        Block::Note(Tone::Warn, t(lang, reason).to_owned()),
        Block::Gap,
        Block::Field(
            t(lang, Msg::FieldServer).to_owned(),
            Line::styled(server, theme.text),
        ),
        Block::Gap,
        Block::Text(Line::styled(t(lang, Msg::PasskeysHint), theme.muted)),
    ];
    panel(frame, state, area, t(lang, Msg::NavPasskeys), true, &blocks);
}
