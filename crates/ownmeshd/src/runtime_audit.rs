//! Local audit trail for [`DaemonRuntime`] (#337, #361).
//!
//! Every event is appended to a hash-chained JSONL log
//! (`state_dir/logs/audit.jsonl`, 10 MiB x 5 rotation through
//! [`AuditChainWriter`]) and mirrored into a fixed-size in-memory ring, so a
//! long-running daemon never grows memory per operation.
//!
//! Events that widen what a principal may do (approving a deferred action,
//! minting a grant, elevated execution, policy changes, leaving lockdown) go
//! through [`DaemonRuntime::append_critical_audit`] *before* they commit: if
//! the record cannot be made durable the action is refused. Everything else is
//! best-effort and only counts failures for `system.diagnose`, because refusing
//! a deny, revoke, or lockdown on a full disk would fail open.

use super::DaemonRuntime;
use ownmesh_ipc::{app_error, IpcError, IpcResult};
use ownmesh_logs::{redact_secrets, AuditChainWriter};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};

/// Recent events kept in memory; older ones live only in the JSONL chain.
pub(super) const AUDIT_RING_CAPACITY: usize = 256;

#[derive(Debug, Clone, Serialize)]
pub(super) struct AuditEntry {
    pub(super) id: String,
    pub(super) event_type: String,
    pub(super) created_at_unix: i64,
    pub(super) capability: Option<String>,
    pub(super) operation_id: Option<String>,
    pub(super) decision: Option<String>,
    pub(super) detail: String,
}

pub(super) struct AuditLog {
    /// `Err` keeps the open failure (corrupt chain tail, permissions). The
    /// daemon stays up for repair, but every critical event is refused.
    writer: Result<AuditChainWriter, String>,
    recent: VecDeque<AuditEntry>,
    write_failures: u64,
}

impl AuditLog {
    /// Open the chain in `logs_dir` and return it with the active file path
    /// (served by the `audit` log provider). A pre-chain `audit.log` is kept
    /// as `audit.legacy.log` rather than deleted or mixed into the chain.
    pub(super) fn open(logs_dir: &Path) -> Result<(Self, PathBuf), String> {
        std::fs::create_dir_all(logs_dir).map_err(|e| e.to_string())?;
        let legacy = logs_dir.join("audit.log");
        let preserved = logs_dir.join("audit.legacy.log");
        if legacy.exists() && !preserved.exists() {
            std::fs::rename(&legacy, &preserved)
                .map_err(|e| format!("preserve legacy audit log: {e}"))?;
        }
        let path = logs_dir.join("audit.jsonl");
        let writer = AuditChainWriter::open(&path).map_err(|e| e.to_string());
        if let Err(error) = &writer {
            tracing::error!(error = %error, "audit chain unavailable; critical actions will be refused");
        }
        let log = Self {
            writer,
            recent: VecDeque::with_capacity(AUDIT_RING_CAPACITY),
            write_failures: 0,
        };
        Ok((log, path))
    }

    fn write(&mut self, entry: &AuditEntry) -> Result<(), String> {
        let written = match &mut self.writer {
            Ok(writer) => writer.append(entry).map(|_| ()).map_err(|e| e.to_string()),
            Err(reason) => Err(format!("audit log unavailable: {reason}")),
        };
        if written.is_err() {
            self.write_failures = self.write_failures.saturating_add(1);
        }
        written
    }

    fn remember(&mut self, entry: AuditEntry) {
        if self.recent.len() == AUDIT_RING_CAPACITY {
            self.recent.pop_front();
        }
        self.recent.push_back(entry);
    }

    #[cfg(test)]
    pub(super) fn recent(&self) -> impl Iterator<Item = &AuditEntry> {
        self.recent.iter()
    }

    /// Health facts for `system.diagnose`.
    pub(super) fn health(&self) -> Value {
        json!({
            "chain_seq": self.writer.as_ref().map_or(0, AuditChainWriter::seq),
            "available": self.writer.is_ok(),
            "write_failures": self.write_failures,
            "recent_entries": self.recent.len(),
        })
    }

    #[cfg(test)]
    pub(super) fn break_writer_for_test(&mut self) {
        self.writer = Err("test-injected audit failure".into());
    }
}

impl DaemonRuntime {
    fn audit_entry(
        event_type: &str,
        capability: Option<&str>,
        operation_id: Option<&str>,
        decision: Option<&str>,
        detail: String,
    ) -> AuditEntry {
        AuditEntry {
            id: Self::new_id("aud_"),
            event_type: event_type.into(),
            created_at_unix: Self::now(),
            capability: capability.map(str::to_owned),
            operation_id: operation_id.map(str::to_owned),
            decision: decision.map(str::to_owned),
            detail: redact_secrets(&detail),
        }
    }

    /// Best-effort audit for events whose action must not depend on the disk.
    pub(super) fn append_audit(
        &mut self,
        event_type: &str,
        capability: Option<&str>,
        operation_id: Option<&str>,
        decision: Option<&str>,
        detail: impl Into<String>,
    ) {
        let entry = Self::audit_entry(
            event_type,
            capability,
            operation_id,
            decision,
            detail.into(),
        );
        if let Err(error) = self.audit.write(&entry) {
            tracing::warn!(event_type, error = %error, "audit append failed");
        }
        self.audit.remember(entry);
    }

    /// Fail-closed audit: call before committing a privilege-widening action
    /// and propagate the error so an unaudited action never happens.
    pub(super) fn append_critical_audit(
        &mut self,
        event_type: &str,
        capability: Option<&str>,
        operation_id: Option<&str>,
        decision: Option<&str>,
        detail: impl Into<String>,
    ) -> IpcResult<()> {
        let entry = Self::audit_entry(
            event_type,
            capability,
            operation_id,
            decision,
            detail.into(),
        );
        self.audit.write(&entry).map_err(|error| IpcError::Remote {
            code: app_error::INTERNAL,
            message: format!("refusing {event_type}: audit record not durable: {error}"),
        })?;
        self.audit.remember(entry);
        Ok(())
    }
}

#[cfg(test)]
#[path = "runtime_audit_tests.rs"]
mod tests;
