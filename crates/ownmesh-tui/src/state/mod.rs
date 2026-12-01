//! Application state, split by view. Pure data: no I/O, no clocks, no env.

pub mod list;
pub mod overlay;
pub mod slot;
pub mod wizard;

pub use list::{ListView, Navigable, Pane};
pub use overlay::{ConfirmDecision, CustodyState, Decision, Overlay, PaletteState};
pub use slot::{AsyncSlot, Fault, FaultKind, Phase, ReqId};
pub use wizard::{SetupOutcome, SetupRequest, WizardState, WizardStep};

use crate::i18n::{Lang, Msg};
use crate::model::{
    ApprovalRow, ApprovalStatus, CheckRow, DaemonInfo, DeviceMeta, DeviceRow, DoctorVerdict,
    LocalSnapshot, SessionRow, SettingsBaseline, TransferRow, WorkspaceMeta, WorkspaceRow,
};
use crate::sanitize::SafeText;
use crate::theme::{Theme, UiEnv};
use ownmesh_policy::AccessPreset;

/// Top-level views. The first [`View::PRIMARY`] get numbered tabs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum View {
    Overview,
    Approvals,
    Devices,
    Workspaces,
    Sessions,
    Transfers,
    Activity,
    Diagnostics,
    Settings,
    Passkeys,
}

impl View {
    pub const ALL: [View; 10] = [
        Self::Overview,
        Self::Approvals,
        Self::Devices,
        Self::Workspaces,
        Self::Sessions,
        Self::Transfers,
        Self::Activity,
        Self::Diagnostics,
        Self::Settings,
        Self::Passkeys,
    ];
    /// Number of views with a numbered tab (`1`–`6`).
    pub const PRIMARY: usize = 6;

    #[must_use]
    pub const fn title(self) -> Msg {
        match self {
            Self::Overview => Msg::NavOverview,
            Self::Approvals => Msg::NavApprovals,
            Self::Devices => Msg::NavDevices,
            Self::Workspaces => Msg::NavWorkspaces,
            Self::Sessions => Msg::NavSessions,
            Self::Transfers => Msg::NavTransfers,
            Self::Activity => Msg::NavActivity,
            Self::Diagnostics => Msg::NavDiagnostics,
            Self::Settings => Msg::NavSettings,
            Self::Passkeys => Msg::NavPasskeys,
        }
    }

    /// English search words for the palette.
    #[must_use]
    pub const fn keywords(self) -> &'static str {
        match self {
            Self::Overview => "home dashboard overview status",
            Self::Approvals => "approval queue ask permit pending",
            Self::Devices => "device machines inventory",
            Self::Workspaces => "workspace folder root",
            Self::Sessions => "session pty shell terminal",
            Self::Transfers => "transfer file copy relay",
            Self::Activity => "activity audit log history",
            Self::Diagnostics => "doctor diagnostics health check",
            Self::Settings => "settings config language policy preset",
            Self::Passkeys => "passkey webauthn security key",
        }
    }

    #[must_use]
    pub fn index(self) -> usize {
        Self::ALL.iter().position(|v| *v == self).unwrap_or(0)
    }

    /// Next or previous view, wrapping.
    #[must_use]
    pub fn step(self, forward: bool) -> Self {
        wizard::cycle(&Self::ALL, self.index(), forward)
    }

    /// `1`–`9`, `0` jump to the matching view.
    #[must_use]
    pub fn from_digit(digit: char) -> Option<Self> {
        "1234567890"
            .find(digit)
            .and_then(|index| Self::ALL.get(index).copied())
    }
}

/// How a toast is colored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastTone {
    Success,
    Warning,
    Error,
}

/// Transient message shown in the key-hint bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub msg: Msg,
    pub detail: Option<SafeText>,
    pub tone: ToastTone,
    pub ticks_left: u16,
}

/// Ticks a toast stays visible (`runtime::TICK` each).
pub const TOAST_TICKS: u16 = 40;

/// Overview quick actions. Views with a numbered tab are not repeated here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverviewAction {
    Setup,
    RepairAgent,
    Approvals,
    Connector,
    Reauthenticate,
    Diagnostics,
}

/// Agent reachability as last observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentLink {
    Checking,
    Connected,
    Offline,
    Refused,
    Error,
}

/// Settings rows the cursor can reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsRow {
    Language,
    Preset,
    Save,
}

impl SettingsRow {
    pub const ALL: [SettingsRow; 3] = [Self::Language, Self::Preset, Self::Save];
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DashboardState {
    pub cursor: usize,
}

/// Settings draft. The draft language is the live UI language.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsState {
    pub cursor: usize,
    /// Chosen preset; `None` keeps the saved one (including Custom).
    pub preset: Option<AccessPreset>,
    pub saving: Option<ReqId>,
    pub error: Option<SafeText>,
}

/// Where activity could come from. The local Agent exposes no activity
/// feed over IPC, so the only honest state is "no source".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ActivityState {
    #[default]
    NoLocalSource,
}

/// Passkeys live with the browser and server; the server offers no listing
/// API, so this terminal can only explain where they are managed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PasskeysState {
    #[default]
    NoListingApi,
}

/// Decisions taken once, on the first local snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Startup {
    /// Apply the configured language (unless `--lang` was given) and open the
    /// wizard when forced or when onboarding is incomplete.
    Pending {
        lang_from_cli: bool,
        force_wizard: bool,
    },
    /// Later loads keep the live language and never reopen the wizard.
    Settled,
}

/// Startup options resolved by `main`.
#[derive(Debug, Clone, Copy, Default)]
pub struct StartOptions {
    pub lang: Option<Lang>,
    pub env: UiEnv,
    pub open_wizard: bool,
}

/// The whole application model.
#[derive(Debug, Clone)]
pub struct AppState {
    pub lang: Lang,
    pub theme: Theme,
    pub view: View,
    pub overlay: Option<Overlay>,
    pub agent: AsyncSlot<DaemonInfo>,
    pub local: AsyncSlot<LocalSnapshot>,
    pub dashboard: DashboardState,
    pub approvals: ListView<ApprovalRow>,
    pub devices: ListView<DeviceRow, DeviceMeta>,
    pub workspaces: ListView<WorkspaceRow, WorkspaceMeta>,
    pub sessions: ListView<SessionRow>,
    pub transfers: ListView<TransferRow>,
    pub activity: ActivityState,
    pub diagnostics: ListView<CheckRow, DoctorVerdict>,
    pub settings: SettingsState,
    pub passkeys: PasskeysState,
    pub toast: Option<Toast>,
    /// Setup waiting on a custody inspection.
    pub pending_setup: Option<(ReqId, SetupRequest)>,
    /// Remaining Agent re-checks after setup started the service.
    pub agent_wait: u8,
    pub startup: Startup,
    pub spinner: usize,
    pub next_req: u64,
    pub quit: bool,
}

impl AppState {
    #[must_use]
    pub fn new(options: StartOptions) -> Self {
        Self {
            lang: options.lang.unwrap_or_default(),
            theme: Theme::new(options.env),
            view: View::Overview,
            overlay: None,
            agent: AsyncSlot::default(),
            local: AsyncSlot::default(),
            dashboard: DashboardState::default(),
            approvals: ListView::default(),
            devices: ListView::default(),
            workspaces: ListView::default(),
            sessions: ListView::default(),
            transfers: ListView::default(),
            activity: ActivityState::NoLocalSource,
            diagnostics: ListView::default(),
            settings: SettingsState::default(),
            passkeys: PasskeysState::NoListingApi,
            toast: None,
            pending_setup: None,
            agent_wait: 0,
            startup: Startup::Pending {
                lang_from_cli: options.lang.is_some(),
                force_wizard: options.open_wizard,
            },
            spinner: 0,
            next_req: 0,
            quit: false,
        }
    }

    /// Issue the next request id.
    pub fn issue(&mut self) -> ReqId {
        self.next_req += 1;
        ReqId(self.next_req)
    }

    /// Show a toast in the key-hint bar.
    pub fn notify(&mut self, msg: Msg, tone: ToastTone, detail: Option<SafeText>) {
        self.toast = Some(Toast {
            msg,
            detail,
            tone,
            ticks_left: TOAST_TICKS,
        });
    }

    #[must_use]
    pub fn agent_link(&self) -> AgentLink {
        match self.agent.phase() {
            Phase::Ready(_)
            | Phase::Loading {
                previous: Some(_),
                fault: None,
            } => AgentLink::Connected,
            Phase::Idle
            | Phase::Loading {
                previous: None,
                fault: None,
            } => AgentLink::Checking,
            Phase::Failed { fault, .. }
            | Phase::Loading {
                fault: Some(fault), ..
            } => match fault.kind {
                FaultKind::AgentOffline => AgentLink::Offline,
                FaultKind::AgentRefused => AgentLink::Refused,
                _ => AgentLink::Error,
            },
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<&LocalSnapshot> {
        self.local.data()
    }

    #[must_use]
    pub fn baseline(&self) -> Option<SettingsBaseline> {
        self.snapshot()
            .and_then(|s| s.settings.as_ref().ok().copied())
    }

    /// `None` until local state is known.
    #[must_use]
    pub fn needs_onboarding(&self) -> Option<bool> {
        self.snapshot()
            .map(|s| s.server_url.is_none() || !s.account_present || s.device_id.is_none())
    }

    /// Pending approvals when the queue is actually known.
    #[must_use]
    pub fn pending_count(&self) -> Option<usize> {
        self.approvals.slot.current().map(|listing| {
            listing
                .list
                .items()
                .iter()
                .filter(|row| row.status == ApprovalStatus::Pending)
                .count()
        })
    }

    /// True when approval decisions can be initiated: Agent is answering and
    /// the approvals snapshot is fresh (not stale).
    #[must_use]
    pub fn can_decide(&self) -> bool {
        self.agent_link() == AgentLink::Connected && !self.approvals.slot.is_stale()
    }

    /// The preset currently saved on disk (never unsaved Settings edits).
    #[must_use]
    pub fn saved_preset(&self) -> Option<AccessPreset> {
        self.baseline().map(|b| b.preset)
    }

    #[must_use]
    pub fn effective_preset(&self) -> Option<AccessPreset> {
        self.settings
            .preset
            .or_else(|| self.baseline().map(|b| b.preset))
    }

    #[must_use]
    pub fn settings_dirty(&self) -> bool {
        self.baseline().is_some_and(|b| {
            b.lang != self.lang || self.settings.preset.is_some_and(|p| p != b.preset)
        })
    }

    /// Actions offered on the Overview, most urgent first; never empty.
    #[must_use]
    pub fn overview_actions(&self) -> Vec<OverviewAction> {
        let mut actions = Vec::with_capacity(6);
        let link = self.agent_link();
        if let Some(local) = self.snapshot() {
            if self.needs_onboarding() == Some(true) {
                actions.push(OverviewAction::Setup);
            } else if matches!(link, AgentLink::Offline | AgentLink::Error)
                || (link == AgentLink::Connected && !local.service_installed)
            {
                actions.push(OverviewAction::RepairAgent);
            }
            if local.server_url.is_some() {
                actions.push(OverviewAction::Connector);
            }
            if self.pending_count().is_some_and(|n| n > 0) {
                // Waiting requests come right after a needed setup or repair.
                let after_fix = matches!(
                    actions.first(),
                    Some(OverviewAction::Setup | OverviewAction::RepairAgent)
                );
                actions.insert(usize::from(after_fix), OverviewAction::Approvals);
            }
            // Session metadata cannot prove an OS-keychain item is still
            // readable, so a recorded login always keeps a recovery path.
            if local.server_url.is_some() && local.account_present {
                actions.push(OverviewAction::Reauthenticate);
            }
        }
        actions.push(OverviewAction::Diagnostics);
        actions
    }

    /// The list behind a list view (`None` for Overview, Settings, …).
    pub fn list_mut(&mut self, view: View) -> Option<&mut dyn Navigable> {
        match view {
            View::Approvals => Some(&mut self.approvals),
            View::Devices => Some(&mut self.devices),
            View::Workspaces => Some(&mut self.workspaces),
            View::Sessions => Some(&mut self.sessions),
            View::Transfers => Some(&mut self.transfers),
            View::Diagnostics => Some(&mut self.diagnostics),
            View::Overview | View::Activity | View::Settings | View::Passkeys => None,
        }
    }

    /// True while something animates or a toast counts down.
    #[must_use]
    pub fn needs_tick(&self) -> bool {
        self.toast.is_some() || (!self.theme.env.reduced_motion && self.any_loading())
    }

    #[must_use]
    pub fn any_loading(&self) -> bool {
        self.agent.is_loading()
            || self.approvals.slot.is_loading()
            || self.devices.slot.is_loading()
            || self.workspaces.slot.is_loading()
            || self.sessions.slot.is_loading()
            || self.transfers.slot.is_loading()
            || self.diagnostics.slot.is_loading()
            || self.settings.saving.is_some()
            || self.pending_setup.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digits_and_brackets_reach_every_view() {
        assert_eq!(View::from_digit('1'), Some(View::Overview));
        assert_eq!(View::from_digit('6'), Some(View::Transfers));
        assert_eq!(View::from_digit('0'), Some(View::Passkeys));
        assert_eq!(View::from_digit('x'), None);
        let mut view = View::Overview;
        for _ in 0..View::ALL.len() {
            view = view.step(true);
        }
        assert_eq!(view, View::Overview);
        assert_eq!(View::Overview.step(false), View::Passkeys);
    }

    #[test]
    fn unknown_state_is_never_reported_as_zero() {
        let state = AppState::new(StartOptions::default());
        assert_eq!(state.pending_count(), None);
        assert_eq!(state.needs_onboarding(), None);
        assert_eq!(state.agent_link(), AgentLink::Checking);
        assert_eq!(state.approvals.known_len(), None);
    }
}
