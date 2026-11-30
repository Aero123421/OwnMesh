//! Reducer outputs: work the runtime performs off the pure core.

use crate::i18n::Lang;
use crate::state::{Decision, ReqId, SetupRequest};
use ownmesh_policy::AccessPreset;

/// One unit of I/O requested by the reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    LoadLocal(ReqId),
    /// `daemon.status`, optionally after a delay (post-setup re-checks).
    FetchAgent {
        req: ReqId,
        delay_ms: u64,
    },
    FetchApprovals(ReqId),
    FetchSessions(ReqId),
    FetchWorkspaces(ReqId),
    FetchTransfers(ReqId),
    /// Explicit, user-initiated control-plane request.
    FetchDevices(ReqId),
    /// `ownmesh doctor --offline --json`.
    RunDoctor(ReqId),
    /// Persist language and (optionally) preset; keeps rules and delegation.
    SaveSettings {
        req: ReqId,
        lang: Lang,
        preset: Option<AccessPreset>,
    },
    InspectCustody(ReqId),
    RepairCustody(ReqId),
    ApplyConfig {
        req: ReqId,
        request: SetupRequest,
    },
    /// Leave the alternate screen and hand the terminal to the CLI.
    Suspend(SuspendJob),
}

/// Work that needs the real terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuspendJob {
    Setup(SetupRequest),
    Reauthenticate,
    Decide {
        decision: Decision,
        exact_id: String,
    },
}
