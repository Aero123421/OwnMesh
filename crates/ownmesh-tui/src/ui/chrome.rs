//! Header, tab bar, and key-hint bar.

use crate::i18n::{t, Lang, Msg};
use crate::state::{AgentLink, AppState, Overlay, Pane, SettingsRow, ToastTone, View, WizardStep};
use crate::theme::Theme;
use crate::widgets::{Badge, KeyHintBar, StatusBar, Toast, Tone};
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

pub(super) fn header(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let lang = state.lang;
    let dot = match state.agent_link() {
        AgentLink::Connected if state.needs_onboarding() == Some(true) => Tone::Warn,
        AgentLink::Connected => Tone::Ok,
        AgentLink::Checking => Tone::Muted,
        AgentLink::Offline | AgentLink::Refused | AgentLink::Error => Tone::Err,
    };
    let (agent, agent_style) = match state.agent_link() {
        AgentLink::Connected => (Msg::AgentConnected, theme.ok),
        AgentLink::Checking => (Msg::AgentChecking, theme.muted),
        AgentLink::Offline => (Msg::AgentNotRunning, theme.err),
        AgentLink::Refused => (Msg::AgentRefused, theme.err),
        AgentLink::Error => (Msg::AgentError, theme.err),
    };
    // Text next to the dot: color alone is invisible under NO_COLOR.
    let mut segments = vec![
        Span::styled(t(lang, Msg::AppName), theme.title),
        Span::styled(t(lang, agent), agent_style),
    ];
    let device = state.snapshot().map(|s| {
        s.device_id.as_ref().map_or_else(
            || t(lang, Msg::HeaderNotEnrolled).to_owned(),
            |id| id.as_str().to_owned(),
        )
    });
    if let Some(device) = device {
        // Long ids must not push the pending badge off the header.
        let device = truncate(&device, DEVICE_COLS, theme.glyphs.ellipsis);
        segments.push(Span::styled(device, theme.text));
    }
    if let Some(preset) = state.effective_preset() {
        segments.push(Span::styled(t(lang, preset_name(preset)), theme.muted));
    }
    // Only a known queue produces a count; unknown is never shown as zero.
    let badge = state.pending_count().filter(|n| *n > 0).map(|pending| {
        let label = format!(
            "! {}",
            t(lang, Msg::HeaderPending).replace("{n}", &pending.to_string())
        );
        Badge::new(&label, Tone::Warn).span(theme)
    });
    frame.render_widget(
        StatusBar {
            theme,
            dot,
            segments,
            badge,
            tail: Span::styled(format!("v{} ", env!("CARGO_PKG_VERSION")), theme.muted),
        },
        area,
    );
}

/// Tab labels shrink evenly when the bar is too narrow; the active tab
/// always keeps its full label.
pub(super) fn tabs(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let mut tabs: Vec<(String, &str, bool)> = View::ALL[..View::PRIMARY]
        .iter()
        .enumerate()
        .map(|(i, view)| {
            (
                (i + 1).to_string(),
                t(state.lang, view.title()),
                *view == state.view,
            )
        })
        .collect();
    if state.view.index() >= View::PRIMARY {
        tabs.push(("+".into(), t(state.lang, state.view.title()), true));
    }
    let width = usize::from(area.width);
    let tab_width = |key: &str, label: &str| display_width(key) + display_width(label) + 3;
    let full: usize = tabs.iter().map(|(k, l, _)| tab_width(k, l)).sum::<usize>() + 1;
    let inactive = tabs.iter().filter(|(_, _, active)| !active).count().max(1);
    let fixed: usize = tabs
        .iter()
        .map(|(k, l, active)| {
            if *active {
                tab_width(k, l)
            } else {
                display_width(k) + 3
            }
        })
        .sum::<usize>()
        + 1;
    let label_budget = width.saturating_sub(fixed) / inactive;
    let mut spans = vec![Span::raw(" ")];
    for (key, label, active) in &tabs {
        let label = if *active || full <= width {
            (*label).to_owned()
        } else {
            truncate(label, label_budget, theme.glyphs.ellipsis)
        };
        let style = if *active {
            theme.tab_active
        } else {
            theme.muted
        };
        let key_style = if *active { theme.tab_active } else { theme.key };
        spans.push(Span::styled(format!(" {key}"), key_style));
        spans.push(Span::styled(format!(" {label} "), style));
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Line::from(spans), area);
}

pub(super) fn hints(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    if let Some(toast) = &state.toast {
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
        frame.render_widget(Toast { theme, tone, text }, area);
        return;
    }
    frame.render_widget(
        KeyHintBar {
            theme,
            hints: hint_pairs(state),
        },
        area,
    );
}

fn hint_pairs(state: &AppState) -> Vec<(&'static str, &'static str)> {
    let lang = state.lang;
    let m = |msg| t(lang, msg);
    let up_down = state.theme.glyphs.up_down;
    let mut pairs = match &state.overlay {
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
        None => view_hints(state, up_down),
    };
    if state.overlay.is_none() {
        // Help and quit outlive the palette hint when the bar runs short.
        pairs.extend([
            ("?", m(Msg::HintHelp)),
            ("q", m(Msg::HintQuit)),
            ("Ctrl+K", m(Msg::HintCommands)),
        ]);
    }
    pairs
}

fn wizard_hints(
    lang: Lang,
    step: WizardStep,
    up_down: &'static str,
) -> Vec<(&'static str, &'static str)> {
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

fn view_hints(state: &AppState, up_down: &'static str) -> Vec<(&'static str, &'static str)> {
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

/// Styled `label  value` row with the label padded to `label_cols`.
pub(super) fn field_line(
    theme: &Theme,
    label: &str,
    value: &str,
    label_cols: usize,
) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            crate::width::pad_to_width(label, label_cols, theme.glyphs.ellipsis),
            theme.muted,
        ),
        Span::styled(format!(" {value}"), theme.text),
    ])
}
