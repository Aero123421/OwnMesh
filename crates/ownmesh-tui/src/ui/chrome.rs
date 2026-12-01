//! Header bar, tab strip, and key-hint bar.

use crate::i18n::{t, Lang, Msg};
use crate::state::{AgentLink, AppState, Overlay, Pane, SettingsRow, ToastTone, View, WizardStep};
use crate::widgets::{column, KeyHintBar, StatusBar, Tone};
use crate::width::{display_width, truncate};
use ownmesh_policy::AccessPreset;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::Frame;

/// Widest device id shown in the header.
const DEVICE_COLS: usize = 18;

pub(super) fn preset_name(preset: AccessPreset) -> Msg {
    match preset {
        AccessPreset::WorkspaceOnly => Msg::PresetWorkspaceOnly,
        AccessPreset::Recommended => Msg::PresetRecommended,
        AccessPreset::Developer => Msg::PresetDeveloper,
        AccessPreset::FullUserAccess => Msg::PresetFullUser,
        AccessPreset::FullAccess => Msg::PresetFullAccess,
        AccessPreset::Custom => Msg::PresetCustom,
    }
}

/// A chrome row's content: the centered column, one column in from its edges.
fn bar_area(area: Rect) -> Rect {
    let column = column(area);
    Rect {
        x: column.x + 1,
        width: column.width.saturating_sub(2),
        ..column
    }
}

pub(super) fn header(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let lang = state.lang;
    frame.buffer_mut().set_style(area, theme.surface);
    let glyphs = &theme.glyphs;
    let (mark, tone, agent) = match state.agent_link() {
        AgentLink::Connected if state.needs_onboarding() == Some(true) => {
            (glyphs.attention, Tone::Warn, None)
        }
        AgentLink::Connected => (glyphs.online, Tone::Ok, None),
        AgentLink::Checking => (glyphs.offline, Tone::Muted, Some(Msg::AgentChecking)),
        AgentLink::Offline => (glyphs.attention, Tone::Err, Some(Msg::AgentNotRunning)),
        AgentLink::Refused => (glyphs.attention, Tone::Err, Some(Msg::AgentRefused)),
        AgentLink::Error => (glyphs.attention, Tone::Err, Some(Msg::AgentError)),
    };
    let mut segments = vec![Span::styled(t(lang, Msg::AppName), theme.title)];
    // A problem is spelled out: the mark's color is invisible under NO_COLOR.
    if let Some(agent) = agent {
        segments.push(Span::styled(t(lang, agent), tone.style(theme)));
    }
    let device = state.snapshot().map(|s| {
        s.device_id.as_ref().map_or_else(
            || t(lang, Msg::HeaderNotEnrolled).to_owned(),
            |id| id.as_str().to_owned(),
        )
    });
    if let Some(device) = device {
        // Long ids must not push the pending badge off the header.
        let device = truncate(&device, DEVICE_COLS, glyphs.ellipsis);
        segments.push(Span::styled(device, theme.muted));
    }
    if let Some(preset) = state.effective_preset() {
        let name = t(lang, preset_name(preset));
        segments.push(if theme.is_tonal() {
            Span::styled(format!(" {name} "), theme.elevated.patch(theme.subtle))
        } else {
            Span::styled(name.to_owned(), theme.subtle)
        });
    }
    // Only a known queue produces a count; unknown is never shown as zero.
    let badge = state.pending_count().filter(|n| *n > 0).map(|pending| {
        let label = t(lang, Msg::HeaderPending).replace("{n}", &pending.to_string());
        Span::styled(format!(" {label} "), theme.solid(theme.warn))
    });
    frame.render_widget(
        StatusBar {
            theme,
            mark: Span::styled(mark, tone.style(theme)),
            segments,
            badge,
            tail: Span::styled(format!("v{}", env!("CARGO_PKG_VERSION")), theme.muted),
        },
        bar_area(area),
    );
}

/// Tab labels shrink evenly when the strip is too narrow; the active tab
/// always keeps its full label.
pub(super) fn tabs(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let area = bar_area(area);
    let pending = state.pending_count().filter(|n| *n > 0);
    let mut tabs: Vec<(String, &str, bool, Option<String>)> = View::ALL[..View::PRIMARY]
        .iter()
        .enumerate()
        .map(|(i, view)| {
            let badge = pending
                .filter(|_| *view == View::Approvals)
                .map(|n| n.to_string());
            (
                (i + 1).to_string(),
                t(state.lang, view.title()),
                *view == state.view,
                badge,
            )
        })
        .collect();
    if state.view.index() >= View::PRIMARY {
        tabs.push(("+".into(), t(state.lang, state.view.title()), true, None));
    }
    let width = usize::from(area.width);
    let extra = |badge: &Option<String>| badge.as_ref().map_or(0, |b| display_width(b) + 1);
    let tab_width = |key: &str, label: &str| display_width(key) + display_width(label) + 4;
    let full: usize = tabs
        .iter()
        .map(|(k, l, _, b)| tab_width(k, l) + extra(b))
        .sum();
    let inactive = tabs.iter().filter(|tab| !tab.2).count().max(1);
    let fixed: usize = tabs
        .iter()
        .map(|(k, l, active, b)| {
            extra(b)
                + if *active {
                    tab_width(k, l)
                } else {
                    display_width(k) + 4
                }
        })
        .sum();
    let label_budget = width.saturating_sub(fixed) / inactive;
    let pill = if theme.is_tonal() {
        theme.elevated.patch(theme.title)
    } else {
        theme.selection
    };
    let mut spans = Vec::new();
    for (key, label, active, badge) in &tabs {
        let label = if *active || full <= width {
            (*label).to_owned()
        } else {
            truncate(label, label_budget, theme.glyphs.ellipsis)
        };
        let (key_style, label_style) = if *active && theme.is_tonal() {
            (pill.patch(theme.accent), pill)
        } else if *active {
            (pill, pill)
        } else {
            (theme.muted, theme.subtle)
        };
        spans.push(Span::styled(format!(" {key}"), key_style));
        spans.push(Span::styled(format!(" {label} "), label_style));
        if let Some(badge) = badge {
            spans.push(Span::styled(badge.clone(), theme.warn));
            spans.push(Span::raw(" "));
        }
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Line::from(spans), area);
}

pub(super) fn hints(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    frame.buffer_mut().set_style(area, theme.surface);
    let notice = state.toast.as_ref().map(|toast| {
        let tone = match toast.tone {
            ToastTone::Success => Tone::Ok,
            ToastTone::Warning => Tone::Warn,
            ToastTone::Error => Tone::Err,
        };
        let mut text = t(state.lang, toast.msg).to_owned();
        if let Some(detail) = toast.detail.as_ref().filter(|d| !d.is_empty()) {
            text.push_str(": ");
            text.push_str(detail.as_str());
        }
        (tone, text)
    });
    let (left, right) = hint_pairs(state);
    frame.render_widget(
        KeyHintBar {
            theme,
            left,
            right,
            notice,
        },
        bar_area(area),
    );
}

type Pairs = Vec<(&'static str, &'static str)>;

/// Contextual hints and the global ones kept on the right.
fn hint_pairs(state: &AppState) -> (Pairs, Pairs) {
    let lang = state.lang;
    let m = |msg| t(lang, msg);
    let up_down = state.theme.glyphs.up_down;
    let overlay = match &state.overlay {
        Some(Overlay::Palette(_)) => vec![
            (up_down, m(Msg::HintMove)),
            ("Enter", m(Msg::HintRun)),
            ("Esc", m(Msg::HintClose)),
        ],
        Some(Overlay::Wizard(wizard)) => wizard_hints(lang, wizard.step, up_down),
        Some(Overlay::Confirm(_)) => {
            vec![("Enter", m(Msg::HintConfirm)), ("Esc", m(Msg::HintCancel))]
        }
        Some(Overlay::Custody(custody)) => {
            let mut pairs = vec![("Esc", m(Msg::HintCancel))];
            if custody.prompt.can_repair() {
                pairs.insert(0, ("Enter", m(Msg::HintConfirm)));
            }
            pairs
        }
        Some(Overlay::Help | Overlay::Connector) => vec![("Esc", m(Msg::HintClose))],
        None => {
            let global = vec![
                ("Ctrl+K", m(Msg::HintCommands)),
                ("?", m(Msg::HintHelp)),
                ("q", m(Msg::HintQuit)),
            ];
            return (view_hints(state, up_down), global);
        }
    };
    (overlay, Vec::new())
}

pub(super) fn wizard_hints(lang: Lang, step: WizardStep, up_down: &'static str) -> Pairs {
    let m = |msg| t(lang, msg);
    match step {
        WizardStep::Server => vec![
            ("Enter", m(Msg::HintNext)),
            ("Esc", m(Msg::HintBack)),
            ("Ctrl+C", m(Msg::HintQuit)),
        ],
        WizardStep::Language | WizardStep::Preset => vec![
            (up_down, m(Msg::HintChange)),
            ("Enter", m(Msg::HintNext)),
            ("Esc", m(Msg::HintBack)),
        ],
        WizardStep::Confirm => vec![("Enter", m(Msg::HintRun)), ("Esc", m(Msg::HintBack))],
        WizardStep::Preparing => vec![("Ctrl+C", m(Msg::HintQuit))],
        WizardStep::Welcome | WizardStep::Done => {
            vec![("Enter", m(Msg::HintNext)), ("Esc", m(Msg::HintClose))]
        }
    }
}

fn view_hints(state: &AppState, up_down: &'static str) -> Pairs {
    let m = |msg| t(state.lang, msg);
    match state.view {
        View::Overview => vec![
            (up_down, m(Msg::HintMove)),
            ("Enter", m(Msg::HintRun)),
            ("[ ]", m(Msg::HintTabs)),
        ],
        View::Settings => {
            let mut pairs = vec![(up_down, m(Msg::HintMove))];
            if SettingsRow::ALL.get(state.settings.cursor) == Some(&SettingsRow::Save) {
                pairs.push(("Enter", m(Msg::HintSave)));
            } else {
                pairs.push(("Enter", m(Msg::HintChange)));
            }
            pairs.extend([("s", m(Msg::HintSave)), ("Esc", m(Msg::HintBack))]);
            pairs
        }
        View::Activity | View::Passkeys => {
            vec![("[ ]", m(Msg::HintTabs)), ("Esc", m(Msg::HintBack))]
        }
        view => {
            let detail = list_focus(state, view) == Pane::Detail;
            let mut pairs = vec![(up_down, m(Msg::HintMove))];
            if detail {
                pairs.push(("Esc", m(Msg::HintBack)));
            } else {
                pairs.push(("Enter", m(Msg::HintOpen)));
            }
            if view == View::Approvals {
                pairs.extend([("a", m(Msg::HintApprove)), ("d", m(Msg::HintDeny))]);
            }
            pairs.extend([("r", m(Msg::HintRefresh)), ("[ ]", m(Msg::HintTabs))]);
            pairs
        }
    }
}

pub(super) fn list_focus(state: &AppState, view: View) -> Pane {
    match view {
        View::Approvals => state.approvals.focus,
        View::Devices => state.devices.focus,
        View::Workspaces => state.workspaces.focus,
        View::Sessions => state.sessions.focus,
        View::Transfers => state.transfers.focus,
        View::Diagnostics => state.diagnostics.focus,
        View::Overview | View::Activity | View::Settings | View::Passkeys => Pane::Master,
    }
}
