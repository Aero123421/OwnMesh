//! Retention for durable approval and grant state (#348).
//!
//! `approvals.json` and `grants.json` are loaded with hard entry budgets, so
//! records that are never reclaimed eventually make the daemon refuse to start.
//! Only records that can no longer affect authorization are dropped: decided
//! approvals past a TTL or beyond a count cap, and expired grants. Pending and
//! executing approvals are never pruned; they are the fail-closed markers for
//! work that has not finished.

use super::ApprovalRecord;
use ownmesh_policy::StoredGrant;
use std::collections::HashMap;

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
#[path = "runtime_retention_tests.rs"]
mod tests;
