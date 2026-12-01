//! Modal overlays. Only one is ever drawn (`AppState::overlay` is exclusive).

use crate::i18n::{t, Msg};
use crate::model::CustodyPrompt;
use crate::palette;
use crate::sanitize::SafeText;
use crate::state::{AppState, ConfirmDecision, CustodyState, Decision, Overlay, PaletteState};
use crate::widgets::{window, Block, Modal, Tone};
use crate::width::truncate;
use ratatui::text::{Line, Span};
use ratatui::Frame;

/// Commands visible at once; the list scrolls to keep the cursor in view.
const PALETTE_ROWS: usize = 10;

pub(super) fn draw(frame: &mut Frame<'_>, state: &AppState) {
    let modal = match &state.overlay {
        None => return,
        Some(Overlay::Help) => help(state),
        Some(Overlay::Palette(palette)) => palette_modal(state, palette),
        Some(Overlay::Wizard(wizard)) => super::wizard::modal(state, wizard),
        Some(Overlay::Connector) => connector(state),
        Some(Overlay::Custody(custody)) => custody_modal(state, custody),
        Some(Overlay::Confirm(confirm)) => confirm_modal(state, confirm),
    };
    let area = frame.area();
    modal.render(area, frame.buffer_mut());
}

fn text(state: &AppState, msg: Msg) -> Block {
    Block::Text(Line::styled(t(state.lang, msg), state.theme.text))
}

fn help(state: &AppState) -> Modal<'_> {
    let body = [
        Msg::HelpTabs,
        Msg::HelpMove,
        Msg::HelpRefresh,
        Msg::HelpCommands,
        Msg::HelpDecide,
        Msg::HelpSetup,
        Msg::HelpQuit,
    ]
    .iter()
    .map(|msg| text(state, *msg))
    .collect();
    Modal {
        theme: &state.theme,
        title: t(state.lang, Msg::HelpTitle),
        meta: None,
        width: 68,
        body,
        keys: vec![("Esc", t(state.lang, Msg::HintClose))],
    }
}

fn palette_modal<'a>(state: &'a AppState, input: &PaletteState) -> Modal<'a> {
    let theme = &state.theme;
    let lang = state.lang;
    let matches = palette::filter(lang, &input.query);
    let shown = SafeText::new(&input.query);
    let query = truncate(shown.as_str(), 56, theme.glyphs.ellipsis);
    let mut body = vec![
        Block::Input(Line::from(vec![
            Span::styled(format!("{} ", theme.glyphs.pointer), theme.accent),
            Span::styled(query, theme.text),
            Span::styled(" ", theme.cursor),
        ])),
        Block::Gap,
    ];
    if matches.is_empty() {
        body.push(Block::Text(Line::styled(
            t(lang, Msg::PaletteEmpty),
            theme.muted,
        )));
    }
    let cursor = input.cursor.min(matches.len().saturating_sub(1));
    for index in window(matches.len(), cursor, PALETTE_ROWS) {
        let command = matches[index];
        body.push(Block::Choice {
            line: Line::styled(palette::label(lang, command), theme.text),
            selected: index == cursor,
            hint: palette::shortcut(command).map(|key| Span::styled(key, theme.muted)),
        });
    }
    Modal {
        theme,
        title: t(lang, Msg::PaletteTitle),
        meta: None,
        width: 64,
        body,
        keys: vec![
            (theme.glyphs.up_down, t(lang, Msg::HintMove)),
            ("Enter", t(lang, Msg::HintRun)),
            ("Esc", t(lang, Msg::HintClose)),
        ],
    }
}

fn connector(state: &AppState) -> Modal<'_> {
    let theme = &state.theme;
    let lang = state.lang;
    let url = state
        .snapshot()
        .and_then(|s| s.server_url.as_deref())
        .map(|url| SafeText::new(&format!("{}/mcp", url.trim_end_matches('/'))));
    let url = match &url {
        Some(url) => Line::styled(url.as_str().to_owned(), theme.accent),
        None => Line::styled(t(lang, Msg::ConnSetupFirst), theme.warn),
    };
    let mut body = vec![
        text(state, Msg::ConnIntro),
        Block::Gap,
        Block::Field(t(lang, Msg::ConnUrl).to_owned(), url),
        Block::Gap,
        text(state, Msg::ConnStep1),
        text(state, Msg::ConnStep2),
    ];
    if cfg!(target_os = "linux") {
        body.extend([
            Block::Gap,
            Block::Note(Tone::Muted, t(lang, Msg::ConnLinger).to_owned()),
        ]);
    }
    Modal {
        theme,
        title: t(lang, Msg::ConnTitle),
        meta: None,
        width: 76,
        body,
        keys: vec![("Esc", t(lang, Msg::HintClose))],
    }
}

fn custody_copy(prompt: CustodyPrompt) -> (Msg, Msg) {
    match prompt {
        CustodyPrompt::Unknown => (Msg::CustodyUnknown, Msg::CustodyKeysUnknown),
        CustodyPrompt::OwnedOnly => (Msg::CustodyOwnedOnly, Msg::CustodyKeysOwnedOnly),
        CustodyPrompt::OwnedAndOther => (Msg::CustodyOwnedAndOther, Msg::CustodyKeysOwnedAndOther),
        CustodyPrompt::OthersOnly => (Msg::CustodyOthersOnly, Msg::CustodyKeysOthersOnly),
    }
}

fn custody_modal<'a>(state: &'a AppState, custody: &CustodyState) -> Modal<'a> {
    let theme = &state.theme;
    let lang = state.lang;
    let (intro, keys) = custody_copy(custody.prompt);
    let mut body = vec![text(state, intro), Block::Gap];
    if let Some(error) = &custody.error {
        body.extend([Block::Note(Tone::Err, error.to_string()), Block::Gap]);
    }
    for finding in &custody.findings {
        let style = if finding.owned_replaceable {
            theme.warn
        } else {
            theme.err
        };
        body.extend([
            Block::Text(Line::styled(
                format!(
                    "[{}] {} mode={:04o} uid={}",
                    finding.layout, finding.path, finding.mode, finding.uid
                ),
                style,
            )),
            Block::Inset(finding.remediation.to_string()),
        ]);
    }
    if custody.findings.is_empty() && custody.error.is_none() {
        body.push(Block::Text(Line::styled(
            t(lang, Msg::CustodyNoFindings),
            theme.muted,
        )));
    }
    body.push(Block::Gap);
    body.push(if custody.repairing.is_some() {
        Block::Text(Line::styled(t(lang, Msg::CustodyChecking), theme.muted))
    } else {
        Block::Text(Line::styled(t(lang, keys), theme.accent))
    });
    Modal {
        theme,
        title: t(lang, Msg::CustodyTitle),
        meta: None,
        width: 80,
        body,
        keys: Vec::new(),
    }
}

fn confirm_modal<'a>(state: &'a AppState, confirm: &ConfirmDecision) -> Modal<'a> {
    let theme = &state.theme;
    let lang = state.lang;
    let title = match confirm.decision {
        Decision::Approve => Msg::ConfirmApproveTitle,
        Decision::Deny => Msg::ConfirmDenyTitle,
    };
    let body = vec![
        Block::Field(
            t(lang, Msg::FieldCapability).to_owned(),
            Line::styled(confirm.capability.to_string(), theme.title),
        ),
        Block::Field(
            t(lang, Msg::FieldId).to_owned(),
            Line::styled(SafeText::new(&confirm.exact_id).to_string(), theme.text),
        ),
        Block::Gap,
        Block::Text(Line::styled(t(lang, Msg::ConfirmDecisionBody), theme.muted)),
    ];
    Modal {
        theme,
        title: t(lang, title),
        meta: None,
        width: 64,
        body,
        keys: vec![
            ("Enter", t(lang, Msg::Confirm)),
            ("Esc", t(lang, Msg::Cancel)),
        ],
    }
}
