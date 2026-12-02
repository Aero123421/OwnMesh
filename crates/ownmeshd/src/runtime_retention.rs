//! Retention for durable approval and grant state (#348).
//!
//! `approvals.json` and `grants.json` are loaded with hard entry budgets, so
//! records that are never reclaimed eventually make the daemon refuse to start.
//! Only records that can no longer affect authorization are dropped: decided
//! approvals past a TTL or beyond a count cap, and expired grants. Pending and
//! executing approvals are never pruned; they are the fail-closed markers for
//! work that has not finished.

use super::state_inventory::APPROVALS_QUARANTINED_FILE;
use super::{
    read_bounded_state_file, ApprovalRecord, MAX_APPROVALS_ENTRIES, MAX_APPROVALS_FILE_BYTES,
    MAX_APPROVAL_VALUE_BYTES,
};
use ownmesh_policy::StoredGrant;
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;

/// Decided approvals stay replayable for retried decisions this long.
pub(super) const DECIDED_APPROVAL_TTL_SECS: i64 = 72 * 60 * 60;
/// Newest decided approvals kept regardless of age.
pub(super) const MAX_DECIDED_APPROVALS: usize = 512;

fn is_decided(record: &ApprovalRecord) -> bool {
    matches!(record.state.as_str(), "approved" | "denied")
}

/// Serialized bytes decided approvals may use, leaving the rest of the
/// `approvals.json` load budget for pending and executing records.
pub(super) const MAX_DECIDED_APPROVAL_BYTES: usize = super::MAX_APPROVALS_FILE_BYTES / 2;

/// Drop decided approvals older than the TTL, then the oldest decided ones
/// beyond [`MAX_DECIDED_APPROVALS`] or [`MAX_DECIDED_APPROVAL_BYTES`]
/// (approved records carry their result body). Returns how many were removed.
pub(super) fn prune_decided_approvals(
    approvals: &mut HashMap<String, ApprovalRecord>,
    now_unix: i64,
) -> usize {
    let before = approvals.len();
    let decided_at =
        |record: &ApprovalRecord| record.decided_at_unix.unwrap_or(record.created_at_unix);
    approvals.retain(|_, record| {
        !is_decided(record)
            || now_unix.saturating_sub(decided_at(record)) < DECIDED_APPROVAL_TTL_SECS
    });
    let mut decided: Vec<(i64, String)> = approvals
        .iter()
        .filter(|(_, record)| is_decided(record))
        .map(|(id, record)| (decided_at(record), id.clone()))
        .collect();
    // Newest first: keep while both the count and byte budgets allow.
    decided.sort_unstable_by(|a, b| b.cmp(a));
    let mut kept_bytes = 0usize;
    for (index, (_, id)) in decided.into_iter().enumerate() {
        let bytes = serde_json::to_vec(&approvals[&id]).map_or(usize::MAX, |v| v.len());
        kept_bytes = kept_bytes.saturating_add(bytes);
        if index >= MAX_DECIDED_APPROVALS || kept_bytes > MAX_DECIDED_APPROVAL_BYTES {
            approvals.remove(&id);
        }
    }
    before - approvals.len()
}

/// Headroom reserved so a pending approval admitted near the ceiling can still
/// transition through `executing` → `approved`/`denied` (adding decision
/// timestamps, approver principal, and a compact result receipt) without
/// breaching [`MAX_APPROVAL_VALUE_BYTES`].
pub(super) const PENDING_APPROVAL_HEADROOM_BYTES: usize = 2_048;
/// Maximum serialized byte size for a newly admitted `pending` approval record.
pub(super) const MAX_PENDING_APPROVAL_VALUE_BYTES: usize =
    MAX_APPROVAL_VALUE_BYTES - PENDING_APPROVAL_HEADROOM_BYTES;

/// Validate a single approval record against [`MAX_APPROVAL_VALUE_BYTES`].
pub(super) fn validate_approval_entry_budget(
    id: &str,
    record: &ApprovalRecord,
) -> Result<usize, String> {
    let bytes = serde_json::to_vec(record)
        .map_err(|e| format!("approval entry {id} serialize failed: {e}"))?;
    if bytes.len() > MAX_APPROVAL_VALUE_BYTES {
        return Err(format!(
            "approval entry {id} exceeds {MAX_APPROVAL_VALUE_BYTES} byte budget ({} bytes)",
            bytes.len()
        ));
    }
    Ok(bytes.len())
}

/// Write-time entry budget: pending records must leave headroom for later
/// decision metadata and compact receipt storage so they can never wedge on
/// approve or deny.
fn validate_approval_write_budget(id: &str, record: &ApprovalRecord) -> Result<usize, String> {
    let bytes = validate_approval_entry_budget(id, record)?;
    if record.state == "pending" && bytes > MAX_PENDING_APPROVAL_VALUE_BYTES {
        return Err(format!(
            "pending approval entry {id} exceeds {MAX_PENDING_APPROVAL_VALUE_BYTES} byte budget ({bytes} bytes)"
        ));
    }
    Ok(bytes)
}

/// Keep decided approval results within [`MAX_APPROVAL_VALUE_BYTES`] so a large
/// approved stdout/file-read response never renders `approvals.json` unloadable.
pub(super) fn compact_decided_approval_result(id: &str, record: &mut ApprovalRecord) {
    if !is_decided(record) || record.result.is_none() {
        return;
    }
    if validate_approval_entry_budget(id, record).is_ok() {
        return;
    }
    let original_bytes = record
        .result
        .as_ref()
        .and_then(|value| serde_json::to_vec(value).ok())
        .map_or(0, |v| v.len());
    record.result = Some(json!({
        "truncated_for_approval_store": true,
        "operation_id": record.operation_id,
        "original_bytes": original_bytes,
    }));
    // Borderline pre-upgrade record whose request alone sits within a few bytes
    // of MAX_APPROVAL_VALUE_BYTES: drop cached result rather than wedging the
    // decided record in `executing`.
    if validate_approval_entry_budget(id, record).is_err() {
        record.result = None;
    }
}

/// Single-source admission check shared with startup loading: validates entry
/// count, per-entry serialized byte budget (with pending headroom), and total
/// pretty-JSON file budget before anything is written to `approvals.json`.
pub(super) fn serialize_and_validate_approvals(
    approvals: &HashMap<String, ApprovalRecord>,
) -> Result<String, String> {
    if approvals.len() > MAX_APPROVALS_ENTRIES {
        return Err(format!(
            "approval state exceeds {MAX_APPROVALS_ENTRIES} entry budget ({})",
            approvals.len()
        ));
    }
    for (key, value) in approvals {
        validate_approval_write_budget(key, value)?;
    }
    let raw = serde_json::to_string_pretty(approvals)
        .map_err(|e| format!("failed to serialize approvals: {e}"))?;
    if raw.len() > MAX_APPROVALS_FILE_BYTES {
        return Err(format!(
            "approval state exceeds {MAX_APPROVALS_FILE_BYTES} byte budget ({} bytes)",
            raw.len()
        ));
    }
    Ok(raw)
}

/// Load `approvals.json` with hard file/count budgets. If an existing file from
/// an earlier release contains an entry exceeding [`MAX_APPROVAL_VALUE_BYTES`],
/// quarantine that entry out of the active map (fail-closed: never left pending
/// or auto-approved) instead of permanently blocking daemon startup.
pub(super) fn load_and_quarantine_approvals(
    path: &Path,
) -> Result<(HashMap<String, ApprovalRecord>, Vec<String>), String> {
    let raw = read_bounded_state_file(path, MAX_APPROVALS_FILE_BYTES, "approval state")?;
    if raw.is_empty() {
        return Ok((HashMap::new(), Vec::new()));
    }
    let mut parsed: HashMap<String, ApprovalRecord> = serde_json::from_slice(&raw)
        .map_err(|e| format!("corrupt approval state {}: {e}", path.display()))?;
    if parsed.len() > MAX_APPROVALS_ENTRIES {
        return Err(format!(
            "approval state {} exceeds {MAX_APPROVALS_ENTRIES} entry budget ({})",
            path.display(),
            parsed.len()
        ));
    }
    let mut quarantined_ids = Vec::new();
    let mut quarantined_meta = Vec::new();
    let keys: Vec<String> = parsed.keys().cloned().collect();
    for key in keys {
        let Some(value) = parsed.get(&key) else {
            continue;
        };
        if let Err(reason) = validate_approval_entry_budget(&key, value) {
            if let Some(removed) = parsed.remove(&key) {
                quarantined_ids.push(key.clone());
                quarantined_meta.push(json!({
                    "id": removed.id,
                    "operation_id": removed.operation_id,
                    "capability": removed.capability,
                    "prior_state": removed.state,
                    "reason": reason,
                }));
            }
        }
    }
    if !quarantined_meta.is_empty() {
        if let Some(parent) = path.parent() {
            let qpath = parent.join(APPROVALS_QUARANTINED_FILE);
            if let Ok(bytes) = serde_json::to_vec_pretty(&quarantined_meta) {
                if let Err(error) = ownmesh_config::atomic_write_without_backup(&qpath, &bytes) {
                    tracing::warn!(
                        path = %qpath.display(),
                        %error,
                        "failed to write quarantined approval metadata"
                    );
                }
            }
        }
    }
    Ok((parsed, quarantined_ids))
}

fn grant_expires_unix(grant: &StoredGrant) -> i64 {
    grant
        .as_temporary()
        .map(|g| g.expires_unix)
        .or_else(|| grant.as_bounded_tool().map(|g| g.expires_unix))
        .unwrap_or(i64::MAX)
}

/// Drop grants whose expiry has passed; they can never authorize again.
pub(super) fn prune_expired_grants(grants: &mut Vec<StoredGrant>, now_unix: i64) -> usize {
    let before = grants.len();
    grants.retain(|grant| grant_expires_unix(grant) > now_unix);
    before - grants.len()
}

#[cfg(test)]
impl super::DaemonRuntime {
    pub(super) fn approval_exists_for_test(&self, id: &str) -> bool {
        self.approvals.contains_key(id)
    }
}

#[cfg(test)]
#[path = "runtime_retention_tests.rs"]
mod tests;
