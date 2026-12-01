//! Setup wizard rendering. The Done page claims success only for an
//! observed `SetupOutcome::Complete` with the Agent actually answering.

use super::chrome::preset_name;
use crate::i18n::{t, Lang, Msg};
use crate::sanitize::SafeText;
use crate::state::wizard::PRESET_CHOICES;
use crate::state::{AgentLink, AppState, SetupOutcome, WizardState, WizardStep};
use crate::widgets::{Modal, Spinner};
use crate::width::truncate;
use ownmesh_policy::AccessPreset;
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Wrap};
use ratatui::Frame;

fn preset_desc(preset: AccessPreset) -> Msg {
    match preset {
        AccessPreset::WorkspaceOnly => Msg::PresetWorkspaceOnlyDesc,
        AccessPreset::Recommended => Msg::PresetRecommendedDesc,
        AccessPreset::Developer => Msg::PresetDeveloperDesc,
        AccessPreset::FullUserAccess => Msg::PresetFullUserDesc,
        AccessPreset::FullAccess => Msg::PresetFullAccessDesc,
        AccessPreset::Custom => Msg::PresetCustomDesc,
    }
}

/// Result page: (headline, style-tone, body lines).
fn done_lines(state: &AppState, wizard: &WizardState) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let spin = Spinner {
        frame: state.spinner,
    }
    .symbol(theme);
    let line = |msg: Msg, style: Style| Line::styled(t(lang, msg), style);
    match &wizard.outcome {
        // Success needs a post-setup Agent answer, not a pre-setup one.
        Some(SetupOutcome::Complete) if state.agent_wait > 0 => vec![
            line(Msg::WizardDone, theme.ok),
            Line::styled(
                format!("{spin} {}", t(lang, Msg::AgentChecking)),
                theme.muted,
            ),
        ],
        Some(SetupOutcome::Complete) => match state.agent_link() {
            AgentLink::Connected => vec![
                line(Msg::WizardDone, theme.ok),
                line(Msg::WizardSaveOk, theme.text),
            ],
            AgentLink::Checking => vec![
                line(Msg::WizardDone, theme.ok),
                Line::styled(
                    format!("{spin} {}", t(lang, Msg::AgentChecking)),
                    theme.muted,
                ),
            ],
            _ => vec![
                line(Msg::WizardDone, theme.warn),
                line(Msg::WizardDoneAgentDown, theme.warn),
            ],
        },
        Some(SetupOutcome::AgentUnavailable(detail)) => {
            let mut lines = vec![
                line(Msg::WizardDone, theme.warn),
                line(Msg::WizardDoneAgentDown, theme.warn),
            ];
            if !detail.is_empty() {
                lines.push(Line::styled(detail.as_str().to_owned(), theme.muted));
            }
            lines
        }
        Some(SetupOutcome::Failed(detail)) => {
            let mut lines = vec![
                line(Msg::WizardFailed, theme.err),
                line(Msg::WizardFailedBody, theme.text),
            ];
            if !detail.is_empty() {
                lines.push(Line::styled(detail.as_str().to_owned(), theme.muted));
            }
            lines
        }
        Some(SetupOutcome::Cancelled) => vec![
            line(Msg::WizardFailed, theme.warn),
            line(Msg::WizardCancelled, theme.text),
        ],
        None => vec![line(Msg::WizardFailed, theme.err)],
    }
}

fn step_lines(state: &AppState, wizard: &WizardState, width: usize) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang: Lang = wizard.lang;
    let heading = |msg: Msg| Line::styled(t(lang, msg), theme.accent);
    let muted = |msg: Msg| Line::styled(t(lang, msg), theme.muted);
    match wizard.step {
        WizardStep::Welcome => vec![
            heading(Msg::WizardWelcome),
            Line::default(),
            Line::styled(t(lang, Msg::WizardWelcomeBody), theme.text),
        ],
        WizardStep::Server => {
            let shown = SafeText::new(&wizard.url);
            let input = truncate(
                shown.as_str(),
                width.saturating_sub(3),
                theme.glyphs.ellipsis,
            );
            vec![
                heading(Msg::WizardServer),
                Line::default(),
                Line::from(vec![
                    Span::styled(format!("{} ", theme.glyphs.pointer), theme.accent),
                    Span::styled(format!("{input}_"), theme.selection),
                ]),
                Line::default(),
                muted(Msg::WizardServerHelp),
            ]
        }
        WizardStep::Language => {
            let mut lines = vec![heading(Msg::WizardLangStep), Line::default()];
            for (index, candidate) in Lang::ALL.iter().enumerate() {
                let selected = index == wizard.lang_index();
                let pointer = if selected { theme.glyphs.pointer } else { " " };
                let style = if selected {
                    theme.selection
                } else {
                    theme.text
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("{pointer} "), theme.accent),
                    Span::styled(
                        format!(" {} ({}) ", candidate.native_name(), candidate.bcp47()),
                        style,
                    ),
                ]));
            }
            lines
        }
        WizardStep::Preset => preset_lines(state, wizard),
        WizardStep::Confirm => confirm_lines(state, wizard),
        WizardStep::Preparing => {
            let spin = Spinner {
                frame: state.spinner,
            }
            .symbol(theme);
            vec![Line::styled(
                format!("{spin} {}", t(lang, Msg::WizardPreparing)),
                theme.muted,
            )]
        }
        WizardStep::Done => done_lines(state, wizard),
    }
}

fn preset_lines(state: &AppState, wizard: &WizardState) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let mut lines = vec![Line::styled(t(lang, Msg::WizardPresetStep), theme.accent)];
    if wizard.keeps_custom() {
        lines.push(Line::styled(
            format!(
                "{} {}",
                theme.glyphs.pointer,
                t(lang, Msg::WizardCustomKept)
            ),
            theme.selection,
        ));
    }
    for (index, preset) in PRESET_CHOICES.iter().enumerate() {
        let selected = wizard.preset_cursor() == Some(index);
        let pointer = if selected { theme.glyphs.pointer } else { " " };
        let style = if selected {
            theme.selection
        } else {
            theme.text
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{pointer} "), theme.accent),
            Span::styled(format!(" {} ", t(lang, preset_name(*preset))), style),
        ]));
        if selected {
            lines.push(Line::styled(
                format!("    {}", t(lang, preset_desc(*preset))),
                theme.muted,
            ));
        }
    }
    lines
}

fn confirm_lines(state: &AppState, wizard: &WizardState) -> Vec<Line<'static>> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let field = |label: Msg, value: String| {
        Line::from(vec![
            Span::styled(format!("{}: ", t(lang, label)), theme.muted),
            Span::styled(value, theme.text),
        ])
    };
    let preset = wizard.selected_preset();
    let mut lines = vec![
        Line::styled(t(lang, Msg::WizardConfirmStep), theme.accent),
        Line::default(),
        field(Msg::FieldServer, SafeText::new(&wizard.url).to_string()),
        field(Msg::SettingsLang, wizard.lang.native_name().to_owned()),
        field(Msg::SettingsPreset, t(lang, preset_name(preset)).to_owned()),
    ];
    if preset == AccessPreset::FullAccess {
        lines.push(Line::styled(t(lang, Msg::WizardFullAccessNote), theme.warn));
    }
    lines.push(Line::default());
    lines.push(Line::styled(t(lang, Msg::WizardConfirmNext), theme.muted));
    lines
}

pub(super) fn draw(frame: &mut Frame<'_>, state: &AppState, wizard: &WizardState) {
    let theme = &state.theme;
    let modal = Modal {
        theme,
        title: t(wizard.lang, Msg::WizardTitle),
        width: 78,
        height: 18,
        border: theme.border_focus,
    };
    let inner = modal.frame(frame.area(), frame.buffer_mut());
    let mut lines = step_lines(state, wizard, usize::from(inner.width));
    if let Some(error) = wizard
        .error
        .as_ref()
        .filter(|_| wizard.step != WizardStep::Done)
    {
        lines.push(Line::default());
        lines.push(Line::styled(
            format!("{}: {}", t(wizard.lang, Msg::WizardUrlInvalid), error),
            theme.err,
        ));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}
