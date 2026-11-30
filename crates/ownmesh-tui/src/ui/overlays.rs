//! Modal overlays. Only one is ever drawn (`AppState::overlay` is exclusive).

use crate::i18n::{t, Msg};
use crate::model::CustodyPrompt;
use crate::palette;
use crate::sanitize::SafeText;
use crate::state::{AppState, ConfirmDecision, CustodyState, Decision, Overlay, PaletteState};
use crate::widgets::{ConfirmModal, Modal};
use crate::width::truncate;
use ratatui::layout::{Constraint, Layout};
use ratatui::text::{Line, Span};
use ratatui::widgets::{List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

pub(super) fn draw(frame: &mut Frame<'_>, state: &AppState) {
    match &state.overlay {
        None => {}
        Some(Overlay::Help) => help(frame, state),
        Some(Overlay::Palette(palette)) => draw_palette(frame, state, palette),
        Some(Overlay::Wizard(wizard)) => super::wizard::draw(frame, state, wizard),
        Some(Overlay::Connector) => connector(frame, state),
        Some(Overlay::Custody(custody)) => draw_custody(frame, state, custody),
        Some(Overlay::Confirm(confirm)) => draw_confirm(frame, state, confirm),
    }
}

fn modal(state: &AppState, title: Msg, width: u16, height: u16) -> Modal<'_> {
    Modal {
        theme: &state.theme,
        title: t(state.lang, title),
        width,
        height,
        border: state.theme.border_focus,
    }
}

fn help(frame: &mut Frame<'_>, state: &AppState) {
    let inner = modal(state, Msg::HelpTitle, 70, 11).frame(frame.area(), frame.buffer_mut());
    let lines: Vec<Line<'static>> = [
        Msg::HelpTabs,
        Msg::HelpMove,
        Msg::HelpRefresh,
        Msg::HelpCommands,
        Msg::HelpDecide,
        Msg::HelpSetup,
        Msg::HelpQuit,
    ]
    .iter()
    .map(|msg| Line::styled(t(state.lang, *msg), state.theme.text))
    .collect();
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn draw_palette(frame: &mut Frame<'_>, state: &AppState, input: &PaletteState) {
    let matches = palette::filter(state.lang, &input.query);
    let rows = u16::try_from(matches.len().clamp(1, 12)).unwrap_or(12);
    let inner =
        modal(state, Msg::PaletteTitle, 64, rows + 4).frame(frame.area(), frame.buffer_mut());
    let [query, list] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(inner);
    let width = usize::from(inner.width).saturating_sub(2);
    let shown = SafeText::new(&input.query);
    frame.render_widget(
        Line::from(vec![
            Span::styled(
                format!("{} ", state.theme.glyphs.pointer),
                state.theme.accent,
            ),
            Span::styled(
                truncate(shown.as_str(), width, state.theme.glyphs.ellipsis),
                state.theme.text,
            ),
        ]),
        query,
    );
    if matches.is_empty() {
        frame.render_widget(
            Line::styled(t(state.lang, Msg::PaletteEmpty), state.theme.muted),
            list,
        );
        return;
    }
    let items: Vec<ListItem<'_>> = matches
        .iter()
        .map(|command| {
            let label = palette::label(state.lang, *command);
            ListItem::new(truncate(&label, width, state.theme.glyphs.ellipsis))
        })
        .collect();
    let mut list_state = ListState::default();
    list_state.select(Some(input.cursor.min(matches.len() - 1)));
    frame.render_stateful_widget(
        List::new(items)
            .style(state.theme.text)
            .highlight_style(state.theme.selection),
        list,
        &mut list_state,
    );
}

fn connector(frame: &mut Frame<'_>, state: &AppState) {
    let theme = &state.theme;
    let lang = state.lang;
    let url = state
        .snapshot()
        .and_then(|s| s.server_url.as_deref())
        .map(|url| SafeText::new(&format!("{}/mcp", url.trim_end_matches('/'))));
    let height = if cfg!(target_os = "linux") { 16 } else { 14 };
    let inner = modal(state, Msg::ConnTitle, 76, height).frame(frame.area(), frame.buffer_mut());
    let mut lines = vec![
        Line::styled(t(lang, Msg::ConnIntro), theme.text),
        Line::default(),
        Line::styled(t(lang, Msg::ConnUrl), theme.muted),
        match &url {
            Some(url) => Line::styled(url.as_str().to_owned(), theme.accent),
            None => Line::styled(t(lang, Msg::ConnSetupFirst), theme.warn),
        },
        Line::default(),
        Line::styled(t(lang, Msg::ConnStep1), theme.text),
        Line::styled(t(lang, Msg::ConnStep2), theme.text),
    ];
    if cfg!(target_os = "linux") {
        lines.push(Line::default());
        lines.push(Line::styled(t(lang, Msg::ConnLinger), theme.muted));
    }
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn custody_copy(prompt: CustodyPrompt) -> (Msg, Msg) {
    match prompt {
        CustodyPrompt::Unknown => (Msg::CustodyUnknown, Msg::CustodyKeysUnknown),
        CustodyPrompt::OwnedOnly => (Msg::CustodyOwnedOnly, Msg::CustodyKeysOwnedOnly),
        CustodyPrompt::OwnedAndOther => (Msg::CustodyOwnedAndOther, Msg::CustodyKeysOwnedAndOther),
        CustodyPrompt::OthersOnly => (Msg::CustodyOthersOnly, Msg::CustodyKeysOthersOnly),
    }
}

fn draw_custody(frame: &mut Frame<'_>, state: &AppState, custody: &CustodyState) {
    let theme = &state.theme;
    let lang = state.lang;
    let (body, keys) = custody_copy(custody.prompt);
    let inner = modal(state, Msg::CustodyTitle, 78, 18).frame(frame.area(), frame.buffer_mut());
    let mut lines = vec![Line::styled(t(lang, body), theme.text), Line::default()];
    if let Some(error) = &custody.error {
        lines.push(Line::styled(error.as_str().to_owned(), theme.err));
        lines.push(Line::default());
    }
    for finding in &custody.findings {
        lines.push(Line::styled(
            format!(
                "[{}] {} mode={:04o} uid={}",
                finding.layout, finding.path, finding.mode, finding.uid
            ),
            if finding.owned_replaceable {
                theme.warn
            } else {
                theme.err
            },
        ));
        lines.push(Line::styled(
            format!("  {}", finding.remediation),
            theme.muted,
        ));
    }
    if custody.findings.is_empty() && custody.error.is_none() {
        lines.push(Line::styled(t(lang, Msg::CustodyNoFindings), theme.muted));
    }
    lines.push(Line::default());
    let keys_line = if custody.repairing.is_some() {
        Line::styled(t(lang, Msg::CustodyChecking), theme.muted)
    } else {
        Line::styled(t(lang, keys), theme.accent)
    };
    lines.push(keys_line);
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

fn draw_confirm(frame: &mut Frame<'_>, state: &AppState, confirm: &ConfirmDecision) {
    let theme = &state.theme;
    let lang = state.lang;
    let title = match confirm.decision {
        Decision::Approve => Msg::ConfirmApproveTitle,
        Decision::Deny => Msg::ConfirmDenyTitle,
    };
    let body = vec![
        Line::from(vec![
            Span::styled(format!("{} ", t(lang, Msg::FieldCapability)), theme.muted),
            Span::styled(confirm.capability.as_str().to_owned(), theme.text),
        ]),
        Line::from(vec![
            Span::styled(format!("{} ", t(lang, Msg::FieldId)), theme.muted),
            Span::styled(confirm.exact_id.clone(), theme.text),
        ]),
        Line::default(),
        Line::styled(t(lang, Msg::ConfirmDecisionBody), theme.muted),
    ];
    frame.render_widget(
        ConfirmModal {
            theme,
            title: t(lang, title),
            body,
            confirm: t(lang, Msg::Confirm),
            cancel: t(lang, Msg::Cancel),
        },
        frame.area(),
    );
}
