//! Shared `state_dir` artefact inventory for `ownmeshd` runtime and remote wipe.
//!
//! Both runtime constructors (`DaemonRuntime::open`, `ensure_remote_supervisor`,
//! `persist_approvals`) and `agent_wipe::wipe_local_state` import these exact
//! path names so erasure targets can never drift from actual storage locations.

pub(crate) const OP_JOURNAL_FILE: &str = "op-journal.json";
pub(crate) const IDEMPOTENCY_JOURNAL_FILE: &str = "idempotency-journal.json";
pub(crate) const APPROVALS_FILE: &str = "approvals.json";
pub(crate) const APPROVALS_QUARANTINED_FILE: &str = "approvals.quarantined.json";
pub(crate) const GRANTS_FILE: &str = "grants.json";
pub(crate) const SESSIONS_DIR: &str = "sessions";
pub(crate) const SESSION_SUPERVISOR_DIR: &str = "session-supervisor";
pub(crate) const SESSION_TRANSITIONS_DIR: &str = "session-transitions";
pub(crate) const REVIEWS_DIR: &str = "reviews";
pub(crate) const TRANSFERS_DIR: &str = "transfers";

/// State files erased on remote wipe.
///
/// Intentionally preserved: `wiped.flag`, `lockdown.flag`,
/// `revoked-clients.json`, and `logs/` (documented hash-chained audit trail).
pub(crate) const WIPE_STATE_FILES: [&str; 13] = [
    "auth_session.json",
    OP_JOURNAL_FILE,
    "op-journal.json.bak",
    IDEMPOTENCY_JOURNAL_FILE,
    APPROVALS_FILE,
    "approvals.json.bak",
    APPROVALS_QUARANTINED_FILE,
    GRANTS_FILE,
    "grants.json.bak",
    "client-credentials.json",
    "management-client.credential",
    "agent-transport-state.json",
    "agent-transport-state.json.bak",
];

/// State directories erased on remote wipe: encrypted keystore fallback,
/// session registry, actual session-supervisor spool + management credentials,
/// transition journals, review manifests/results, and transfer journals/parts.
pub(crate) const WIPE_STATE_DIRS: [&str; 6] = [
    "keystore",
    SESSIONS_DIR,
    SESSION_SUPERVISOR_DIR,
    SESSION_TRANSITIONS_DIR,
    REVIEWS_DIR,
    TRANSFERS_DIR,
];
