//! Header bar, tab strip, and key-hint bar.

use crate::i18n::{t, Lang, Msg};
use crate::palette::{self, Command};
use crate::state::{AgentLink, AppState, Overlay, Pane, SettingsRow, ToastTone, View, WizardStep};
use crate::theme::Theme;
use crate::widgets::{column, key_hint, Badge, KeyHintBar, StatusBar, Tone};
use crate::width::{display_width, line_width, truncate};
use ownmesh_policy::AccessPreset;
use ratatui::layout::Rect;
use ratatui::style::Modifier;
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
    if let Some(preset) = state.saved_preset() {
        // Full Access never asks, so its chip carries the warning tone.
        let tone = if preset == AccessPreset::FullAccess {
            Tone::Warn
        } else {
            Tone::Muted
        };
        segments.push(Badge::new(t(lang, preset_name(preset)), tone).span(theme));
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
            aside: Some(Line::from(Vec::from(key_hint(
                theme,
                "Ctrl+K",
                t(lang, Msg::HintCommands),
            )))),
            tail: Span::styled(format!("v{}", env!("CARGO_PKG_VERSION")), theme.muted),
        },
        bar_area(area),
    );
}

/// Secondary views offered at the right of the tab strip when it has room.
const QUICK: [View; 2] = [View::Diagnostics, View::Settings];
/// Columns between tabs.
const TAB_GAP: usize = 1;

/// One tab: its digit, label, and the pending count on Approvals.
struct Tab {
    key: &'static str,
    label: &'static str,
    active: bool,
    badge: Option<String>,
}

impl Tab {
    /// ` 1 label ` plus ` n` for a badge.
    fn width(&self, label_cols: usize) -> usize {
        display_width(self.key)
            + label_cols
            + 3
            + self.badge.as_ref().map_or(0, |b| display_width(b) + 1)
    }

    fn spans(&self, theme: &Theme, label: &str, quiet: bool) -> Vec<Span<'static>> {
        let pill = if theme.is_tonal() {
            theme.selection.patch(theme.title)
        } else {
            theme.selection
        };
        let (key, text) = match (self.active, theme.is_tonal()) {
            (true, true) => (pill.patch(theme.accent), pill),
            (true, false) => (pill, pill),
            (false, _) if quiet => (theme.muted, theme.muted),
            (false, _) => (theme.muted, theme.subtle),
        };
        let mut spans = vec![Span::styled(format!(" {}", self.key), key)];
        if let Some(badge) = &self.badge {
            if self.active {
                let badge_style = if theme.is_tonal() {
                    pill.patch(theme.warn).add_modifier(Modifier::BOLD)
                } else {
                    pill
                };
                spans.push(Span::styled(format!(" {label}"), text));
                spans.push(Span::styled(format!(" {badge} "), badge_style));
            } else {
                spans.push(Span::styled(format!(" {label} "), text));
                spans.push(Span::styled(
                    format!("{badge} "),
                    theme.warn.add_modifier(Modifier::BOLD),
                ));
            }
        } else {
            spans.push(Span::styled(format!(" {label} "), text));
        }
        spans
    }
}

/// Primary tabs on the left, secondary views on the right. Inactive labels
/// shrink evenly when the strip is too narrow; the active tab always keeps
/// its full label, and quick secondary tabs only take surplus width.
pub(super) fn tabs(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
    let area = bar_area(area);
    let pending = state.pending_count().filter(|n| *n > 0);
    let tab = |view: View| Tab {
        key: palette::shortcut(Command::Goto(view)).unwrap_or_default(),
        label: t(state.lang, view.title()),
        active: view == state.view,
        badge: pending
            .filter(|_| view == View::Approvals)
            .map(|n| n.to_string()),
    };
    let primary: Vec<Tab> = View::ALL[..View::PRIMARY].iter().map(|v| tab(*v)).collect();
    let mut secondary: Vec<Tab> = View::ALL[View::PRIMARY..]
        .iter()
        .filter(|view| **view == state.view || QUICK.contains(view))
        .map(|v| tab(*v))
        .collect();
    let width = usize::from(area.width);
    let full = |tabs: &[Tab]| {
        tabs.iter()
            .map(|tab| tab.width(display_width(tab.label)) + TAB_GAP)
            .sum::<usize>()
    };
    if full(&primary) + full(&secondary) + 2 > width {
        secondary.retain(|tab| tab.active);
    }
    let right_cols = full(&secondary);
    let room = width.saturating_sub(right_cols + usize::from(right_cols > 0) * 2);
    let inactive = primary.iter().filter(|tab| !tab.active).count().max(1);
    let fixed: usize = primary
        .iter()
        .map(|tab| {
            TAB_GAP
                + tab.width(if tab.active {
                    display_width(tab.label)
                } else {
                    0
                })
        })
        .sum();
    let budget = room.saturating_sub(fixed) / inactive;
    let mut left = Vec::new();
    for tab in &primary {
        let label = if tab.active || full(&primary) <= room {
            tab.label.to_owned()
        } else {
            truncate(tab.label, budget, theme.glyphs.ellipsis)
        };
        left.extend(tab.spans(theme, &label, false));
        left.push(Span::raw(" ".repeat(TAB_GAP)));
    }
    frame.render_widget(Line::from(left), area);
    let mut right = Vec::new();
    for tab in &secondary {
        right.push(Span::raw(" ".repeat(TAB_GAP)));
        right.extend(tab.spans(theme, tab.label, true));
    }
    let right = Line::from(right);
    let cols = u16::try_from(line_width(&right))
        .unwrap_or(0)
        .min(area.width);
    frame
        .buffer_mut()
        .set_line(area.right() - cols, area.y, &right, cols);
}

pub(super) fn hints(frame: &mut Frame<'_>, state: &AppState, area: Rect) {
    let theme = &state.theme;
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
        WizardStep::Welcome => vec![("Enter", m(Msg::HintNext)), ("Esc", m(Msg::HintClose))],
        WizardStep::Done => vec![("Enter", m(Msg::HintClose)), ("Esc", m(Msg::HintClose))],
    }
}

fn view_hints(state: &AppState, up_down: &'static str) -> Pairs {
    let m = |msg| t(state.lang, msg);
    match state.view {
        View::Overview => vec![
            (up_down, m(Msg::HintMove)),
            ("Enter", m(Msg::HintRun)),
            ("Tab", m(Msg::HintTabs)),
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
            vec![("Tab", m(Msg::HintTabs)), ("Esc", m(Msg::HintBack))]
        }
        view => {
            let detail = list_focus(state, view) == Pane::Detail;
            let mut pairs = vec![(up_down, m(Msg::HintMove))];
            if detail {
                pairs.push(("Esc", m(Msg::HintBack)));
            } else {
                pairs.push(("Enter", m(Msg::HintOpen)));
            }
            if view == View::Approvals && state.can_decide() {
                pairs.extend([("a", m(Msg::HintApprove)), ("d", m(Msg::HintDeny))]);
            }
            pairs.extend([("r", m(Msg::HintRefresh)), ("Tab", m(Msg::HintTabs))]);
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
