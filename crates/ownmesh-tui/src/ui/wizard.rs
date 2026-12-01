//! Setup wizard card. The Done page claims success only for an observed
//! `SetupOutcome::Complete` with the Agent actually answering.

use super::chrome::{preset_name, wizard_hints};
use crate::i18n::{t, Lang, Msg};
use crate::sanitize::SafeText;
use crate::state::wizard::PRESET_CHOICES;
use crate::state::{AgentLink, AppState, SetupOutcome, WizardState, WizardStep};
use crate::widgets::{Block, Modal, Spinner, Tone};
use crate::width::truncate_tail;
use ownmesh_policy::AccessPreset;
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use std::cmp::Ordering;

/// Columns of the URL shown in the server field (leaves room for cursor inside
/// the framed input).
const URL_COLS: usize = 56;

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

/// The steps the user walks through, with their short trail names.
const TRAIL: [(WizardStep, Msg); 5] = [
    (WizardStep::Welcome, Msg::StepStart),
    (WizardStep::Server, Msg::StepServer),
    (WizardStep::Language, Msg::StepLanguage),
    (WizardStep::Preset, Msg::StepAccess),
    (WizardStep::Confirm, Msg::StepReview),
];

/// Done steps carry a check, the current one is an accent chip, the rest
/// wait in muted text. `None` once the user is past the walk-through.
fn trail(state: &AppState, lang: Lang, step: WizardStep) -> Option<(usize, Line<'static>)> {
    let theme = &state.theme;
    let current = TRAIL.iter().position(|(s, _)| *s == step)?;
    let mut spans = Vec::new();
    for (index, (_, msg)) in TRAIL.iter().enumerate() {
        if index > 0 {
            spans.push(Span::styled(theme.glyphs.separator, theme.rule));
        }
        let name = t(lang, *msg);
        let number = index + 1;
        match index.cmp(&current) {
            Ordering::Less => {
                spans.push(Span::styled(theme.glyphs.done, theme.ok));
                spans.push(Span::styled(format!(" {name}"), theme.subtle));
            }
            Ordering::Equal if theme.is_tonal() => {
                spans.push(Span::styled(
                    format!(" {number} {name} "),
                    theme.chips.accent,
                ));
            }
            Ordering::Equal => {
                let style = theme
                    .accent
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED);
                spans.push(Span::styled(format!("{number} {name}"), style));
            }
            Ordering::Greater => {
                spans.push(Span::styled(format!("{number} {name}"), theme.muted));
            }
        }
    }
    Some((current + 1, Line::from(spans)))
}

fn waiting(state: &AppState, lang: Lang, msg: Msg) -> Block {
    let spin = Spinner {
        frame: state.spinner,
    }
    .symbol(&state.theme);
    Block::Text(Line::styled(
        format!("{spin} {}", t(lang, msg)),
        state.theme.muted,
    ))
}

/// The result page, honest about what was observed.
fn done_blocks(state: &AppState, wizard: &WizardState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let headline = |tone, msg| Block::Headline(tone, t(lang, msg).to_owned());
    let body = |msg| Block::Text(Line::styled(t(lang, msg), theme.text));
    let detail = |detail: &SafeText| {
        (!detail.is_empty())
            .then(|| [Block::Gap, Block::Inset(detail.to_string())])
            .into_iter()
            .flatten()
    };
    let mut blocks = Vec::new();
    match &wizard.outcome {
        // Success needs a post-setup Agent answer, not a pre-setup one.
        Some(SetupOutcome::Complete) => match (state.agent_wait > 0, state.agent_link()) {
            (false, AgentLink::Connected) => {
                blocks.extend([headline(Tone::Ok, Msg::WizardDone), Block::Gap]);
                blocks.push(body(Msg::WizardSaveOk));
            }
            (true, _) | (false, AgentLink::Checking) => {
                blocks.extend([headline(Tone::Ok, Msg::WizardDone), Block::Gap]);
                blocks.push(waiting(state, lang, Msg::AgentChecking));
            }
            _ => {
                blocks.extend([headline(Tone::Warn, Msg::WizardDone), Block::Gap]);
                blocks.push(body(Msg::WizardDoneAgentDown));
            }
        },
        Some(SetupOutcome::AgentUnavailable(reason)) => {
            blocks.extend([headline(Tone::Warn, Msg::WizardDone), Block::Gap]);
            blocks.push(body(Msg::WizardDoneAgentDown));
            blocks.extend(detail(reason));
        }
        Some(SetupOutcome::Failed(reason)) => {
            blocks.extend([headline(Tone::Err, Msg::WizardFailed), Block::Gap]);
            blocks.push(body(Msg::WizardFailedBody));
            blocks.extend(detail(reason));
        }
        Some(SetupOutcome::Cancelled) => {
            blocks.extend([headline(Tone::Warn, Msg::WizardFailed), Block::Gap]);
            blocks.push(body(Msg::WizardCancelled));
        }
        None => blocks.push(headline(Tone::Err, Msg::WizardFailed)),
    }
    blocks
}

fn choice(line: Line<'static>, selected: bool) -> Block {
    Block::Choice {
        line,
        selected,
        hint: None,
    }
}

fn step_blocks(state: &AppState, wizard: &WizardState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let heading = |msg: Msg| Block::Text(Line::styled(t(lang, msg), theme.title));
    let muted = |msg: Msg| Block::Text(Line::styled(t(lang, msg), theme.subtle));
    match wizard.step {
        WizardStep::Welcome => vec![
            heading(Msg::WizardWelcome),
            Block::Gap,
            muted(Msg::WizardWelcomeBody),
        ],
        WizardStep::Server => {
            let shown = SafeText::new(&wizard.url);
            let input = truncate_tail(shown.as_str(), URL_COLS, theme.glyphs.ellipsis);
            vec![
                heading(Msg::WizardServer),
                Block::Gap,
                Block::Input(
                    Line::from(vec![
                        Span::styled(input, theme.text),
                        Span::styled(" ", theme.cursor),
                    ]),
                    None,
                ),
                Block::Gap,
                muted(Msg::WizardServerHelp),
            ]
        }
        WizardStep::Language => {
            let mut blocks = vec![heading(Msg::WizardLangStep), Block::Gap];
            for (index, candidate) in Lang::ALL.iter().enumerate() {
                blocks.push(choice(
                    Line::from(vec![
                        Span::styled(candidate.native_name(), theme.text),
                        Span::styled(format!("  {}", candidate.bcp47()), theme.muted),
                    ]),
                    index == wizard.lang_index(),
                ));
            }
            blocks
        }
        WizardStep::Preset => preset_blocks(state, wizard),
        WizardStep::Confirm => confirm_blocks(state, wizard),
        WizardStep::Preparing => vec![waiting(state, lang, Msg::WizardPreparing)],
        WizardStep::Done => done_blocks(state, wizard),
    }
}

fn preset_blocks(state: &AppState, wizard: &WizardState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let mut blocks = vec![
        Block::Text(Line::styled(t(lang, Msg::WizardPresetStep), theme.title)),
        Block::Gap,
    ];
    if wizard.keeps_custom() {
        blocks.push(choice(
            Line::styled(t(lang, Msg::WizardCustomKept), theme.text),
            true,
        ));
    }
    for (index, preset) in PRESET_CHOICES.iter().enumerate() {
        blocks.push(choice(
            Line::styled(t(lang, preset_name(*preset)), theme.text),
            wizard.preset_cursor() == Some(index),
        ));
    }
    let described = wizard
        .preset_cursor()
        .map_or(AccessPreset::Custom, |index| PRESET_CHOICES[index]);
    blocks.extend([
        Block::Gap,
        Block::Note(Tone::Muted, t(lang, preset_desc(described)).to_owned()),
    ]);
    blocks
}

fn confirm_blocks(state: &AppState, wizard: &WizardState) -> Vec<Block> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let field = |label: Msg, value: String| {
        Block::Field(t(lang, label).to_owned(), Line::styled(value, theme.text))
    };
    let preset = wizard.selected_preset();
    let mut blocks = vec![
        Block::Text(Line::styled(t(lang, Msg::WizardConfirmStep), theme.title)),
        Block::Gap,
        field(Msg::FieldServer, SafeText::new(&wizard.url).to_string()),
        field(Msg::SettingsLang, wizard.lang.native_name().to_owned()),
        field(Msg::SettingsPreset, t(lang, preset_name(preset)).to_owned()),
    ];
    if preset == AccessPreset::FullAccess {
        blocks.extend([
            Block::Gap,
            Block::Note(Tone::Warn, t(lang, Msg::WizardFullAccessNote).to_owned()),
        ]);
    }
    blocks.extend([
        Block::Gap,
        Block::Text(Line::styled(t(lang, Msg::WizardConfirmNext), theme.subtle)),
    ]);
    blocks
}

pub(super) fn modal<'a>(state: &'a AppState, wizard: &WizardState) -> Modal<'a> {
    let theme = &state.theme;
    let lang = wizard.lang;
    let mut body = Vec::new();
    let meta = trail(state, lang, wizard.step).map(|(n, line)| {
        body.extend([Block::Text(line), Block::Gap]);
        format!("{n} / {}", TRAIL.len())
    });
    body.extend(step_blocks(state, wizard));
    if let Some(error) = wizard
        .error
        .as_ref()
        .filter(|_| wizard.step != WizardStep::Done)
    {
        body.extend([
            Block::Gap,
            Block::Note(
                Tone::Err,
                format!("{}: {error}", t(lang, Msg::WizardUrlInvalid)),
            ),
        ]);
    }
    Modal {
        theme,
        title: t(lang, Msg::WizardTitle),
        meta,
        width: 72,
        body,
        keys: wizard_hints(lang, wizard.step, theme.glyphs.up_down),
    }
}
