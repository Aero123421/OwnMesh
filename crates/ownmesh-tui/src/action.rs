//! Reducer inputs: terminal events, timers, and worker results.

use crate::model::{
    ApprovalRow, CheckRow, CustodyFinding, DaemonInfo, DeviceMeta, DeviceRow, DoctorVerdict,
    LocalSnapshot, SessionRow, SettingsBaseline, TransferRow, WorkspaceMeta, WorkspaceRow,
};
use crate::sanitize::SafeText;
use crate::state::{Fault, ReqId, SetupOutcome};
use crossterm::event::KeyEvent;

/// Everything that can change [`crate::state::AppState`].
#[derive(Debug, Clone)]
pub enum Action {
    Key(KeyEvent),
    Paste(String),
    Resize,
    /// Animation / toast clock (only delivered while `needs_tick`).
    Tick,
    /// Periodic local Agent poll.
    RefreshDue,
    Loaded(Loaded),
    Suspended(SuspendOutcome),
}

/// Worker results, each tagged with the request it answers.
#[derive(Debug, Clone)]
pub enum Loaded {
    Local(ReqId, Result<LocalSnapshot, Fault>),
    Agent(ReqId, Result<DaemonInfo, Fault>),
    Approvals(ReqId, Result<Vec<ApprovalRow>, Fault>),
    Sessions(ReqId, Result<Vec<SessionRow>, Fault>),
    Workspaces(ReqId, Result<(Vec<WorkspaceRow>, WorkspaceMeta), Fault>),
    Transfers(ReqId, Result<Vec<TransferRow>, Fault>),
    Devices(ReqId, Result<(Vec<DeviceRow>, DeviceMeta), Fault>),
    Doctor(ReqId, Result<(Vec<CheckRow>, DoctorVerdict), Fault>),
    SettingsSaved(ReqId, Result<SettingsBaseline, SafeText>),
    /// Custody findings before setup (empty = clean).
    Custody(ReqId, Result<Vec<CustodyFinding>, SafeText>),
    /// Findings still blocking after a consented repair.
    CustodyRepaired(ReqId, Result<Vec<CustodyFinding>, SafeText>),
    /// Non-interactive wizard request written to disk.
    ConfigApplied(ReqId, Result<(), SafeText>),
}

/// Result of an approval decision handed to the CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionOutcome {
    Applied,
    Failed,
    TimedOut,
    Cancelled,
}

/// Result of a job that borrowed the terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuspendOutcome {
    Setup(SetupOutcome),
    Reauthenticated(bool),
    Decision(DecisionOutcome),
}
