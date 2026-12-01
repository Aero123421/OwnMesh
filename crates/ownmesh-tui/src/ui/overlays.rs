//! Modal overlays. Only one is ever drawn (`AppState::overlay` is exclusive).

use crate::i18n::{t, Msg};
use crate::model::CustodyPrompt;
use crate::palette::{self, Command};
use crate::sanitize::SafeText;
use crate::state::{AppState, ConfirmDecision, CustodyState, Decision, Overlay, PaletteState};
use crate::widgets::{keycap, window, Block, Modal, Tone};
use crate::width::truncate_tail;
use ratatui::text::{Line, Span};
use ratatui::Frame;

/// Palette rows other than the list: input frame (3) and a gap, plus the
/// dialog chrome and a row of screen margin above and below.
const PALETTE_FIXED_ROWS: u16 = 4 + 6 + 2;
/// The palette never lists fewer rows than this, however short the screen.
const PALETTE_MIN_ROWS: usize = 6;

pub(super) fn draw(frame: &mut Frame<'_>, state: &AppState) {
    let area = frame.area();
    let modal = match &state.overlay {
        None => return,
        Some(Overlay::Help) => help(state),
        Some(Overlay::Palette(palette)) => {
            let rows = usize::from(area.height.saturating_sub(PALETTE_FIXED_ROWS));
            palette_modal(state, palette, rows.max(PALETTE_MIN_ROWS))
        }
        Some(Overlay::Wizard(wizard)) => super::wizard::modal(state, wizard),
        Some(Overlay::Connector) => connector(state),
        Some(Overlay::Custody(custody)) => custody_modal(state, custody),
        Some(Overlay::Confirm(confirm)) => confirm_modal(state, confirm),
    };
    modal.render(area, frame.buffer_mut());
}

fn text(state: &AppState, msg: Msg) -> Block {
    Block::Text(Line::styled(t(state.lang, msg), state.theme.text))
}

/// Keys that do the same thing, and what they do.
type KeyRow = (Vec<&'static str>, Msg);

/// Key caps in an aligned column, grouped like the palette.
fn help(state: &AppState) -> Modal<'_> {
    let theme = &state.theme;
    let lang = state.lang;
    let up_down = theme.glyphs.up_down;
    // The ASCII arrow glyph already reads `j/k`.
    let move_keys = if theme.env.ascii {
        vec![up_down]
    } else {
        vec![up_down, "j", "k"]
    };
    let groups: [(Msg, Vec<KeyRow>); 2] = [
        (
            Msg::PaletteNav,
            vec![
                (vec!["1-9, 0"], Msg::HelpJump),
                (vec!["Tab", "Shift+Tab"], Msg::HelpCycle),
                (move_keys, Msg::HelpMove),
                (vec!["Enter", "l"], Msg::HelpOpen),
                (vec!["Esc", "h"], Msg::HelpBack),
            ],
        ),
        (
            Msg::PaletteActions,
            vec![
                (vec!["r"], Msg::HelpRefresh),
                (vec!["Ctrl+K", ":", "/"], Msg::HelpCommands),
                (vec!["a", "d"], Msg::HelpDecide),
                (vec!["w"], Msg::HelpSetup),
                (vec!["q", "Ctrl+C"], Msg::HelpQuit),
            ],
        ),
    ];
    let mut body = Vec::new();
    for (index, (heading, rows)) in groups.into_iter().enumerate() {
        if index > 0 {
            body.push(Block::Gap);
        }
        body.push(Block::Section(t(lang, heading).to_owned(), None));
        body.extend(
            rows.into_iter()
                .map(|(keys, msg)| Block::Keys(keys, t(lang, msg).to_owned())),
        );
    }
    Modal {
        theme,
        title: t(lang, Msg::HelpTitle),
        meta: None,
        width: 72,
        body,
        keys: vec![("Esc", t(lang, Msg::HintClose))],
    }
}

/// One palette row: spacing, a group heading, or the command at a match
/// index.
enum Entry {
    Gap,
    Heading(Msg),
    Command(usize),
}

/// Matches grouped under Navigation and Actions headings, in catalog order.
fn entries(matches: &[Command]) -> Vec<Entry> {
    let mut out = Vec::with_capacity(matches.len() + 3);
    let mut last = None;
    for (index, command) in matches.iter().enumerate() {
        let group = if matches!(command, Command::Goto(_)) {
            Msg::PaletteNav
        } else {
            Msg::PaletteActions
        };
        if last != Some(group) {
            if last.is_some() {
                out.push(Entry::Gap);
            }
            out.push(Entry::Heading(group));
            last = Some(group);
        }
        out.push(Entry::Command(index));
    }
    out
}

/// Search field with a match counter, then the grouped commands windowed to
/// `rows` so the cursor stays visible.
fn palette_modal<'a>(state: &'a AppState, input: &PaletteState, rows: usize) -> Modal<'a> {
    let theme = &state.theme;
    let lang = state.lang;
    let matches = palette::filter(lang, &input.query);
    let shown = SafeText::new(&input.query);
    let mut field = vec![Span::styled(
        format!("{} ", theme.glyphs.pointer),
        theme.accent,
    )];
    if shown.is_empty() {
        field.push(Span::styled(" ", theme.cursor));
        field.push(Span::styled(t(lang, Msg::PaletteSearch), theme.muted));
    } else {
        // Reserve room inside the 64-col framed input for `> `, cursor, and `18 / 18`.
        field.push(Span::styled(
            truncate_tail(shown.as_str(), 40, theme.glyphs.ellipsis),
            theme.text,
        ));
        field.push(Span::styled(" ", theme.cursor));
    }
    let counter = format!("{} / {}", matches.len(), palette::all().len());
    let mut body = vec![
        Block::Input(Line::from(field), Some(Line::styled(counter, theme.muted))),
        Block::Gap,
    ];
    if matches.is_empty() {
        body.push(Block::Text(Line::styled(
            t(lang, Msg::PaletteEmpty),
            theme.muted,
        )));
    }
    let cursor = input.cursor.min(matches.len().saturating_sub(1));
    let entries = entries(&matches);
    let at = entries
        .iter()
        .position(|entry| matches!(entry, Entry::Command(index) if *index == cursor))
        .unwrap_or(0);
    for entry in &entries[window(entries.len(), at, rows)] {
        body.push(match entry {
            Entry::Gap => Block::Gap,
            Entry::Heading(msg) => Block::Text(Line::styled(t(lang, *msg), theme.subtle)),
            Entry::Command(index) => {
                let command = matches[*index];
                let selected = *index == cursor;
                // Stacked caps merge into a column; only the selection is raised.
                let hint = palette::shortcut(command).map(|key| {
                    let mut cap = keycap(theme, key);
                    if !selected {
                        cap.style = theme.muted;
                    }
                    Line::from(cap)
                });
                Block::Choice {
                    line: Line::styled(palette::title(lang, command), theme.text),
                    selected,
                    hint,
                }
            }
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
    let mut modal_keys = vec![("Esc", t(lang, Msg::HintCancel))];
    if custody.prompt.can_repair() && custody.repairing.is_none() {
        modal_keys.insert(0, ("Enter", t(lang, Msg::HintConfirm)));
    }
    Modal {
        theme,
        title: t(lang, Msg::CustodyTitle),
        meta: None,
        width: 80,
        body,
        keys: modal_keys,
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
