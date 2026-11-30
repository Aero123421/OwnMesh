//! Fail-open desktop notifications for pending approvals (#390).
//!
//! Every approval mutation persists through `persist_approvals`, which calls
//! [`DaemonRuntime::sync_approval_notifications`] after a successful write.
//! The sync diffs the pending set against what was already announced: newly
//! pending operations are announced, and operations that left `pending`
//! (approved, denied, executing, expired, pruned) are dismissed. Calls only
//! `try_send` into the notification actor, so the approval path never blocks
//! on, or fails because of, the desktop notification service.

use super::{ApprovalRecord, DaemonRuntime};
use ownmesh_config::OwnMeshConfig;
use ownmesh_notify::{select_backend, ApprovalNotice, NotifyHandle};
use std::collections::{HashMap, HashSet};

/// Announced-operation tracking plus the actor handle.
pub(super) struct ApprovalNotifier {
    handle: NotifyHandle,
    issuer: Option<String>,
    device_label: String,
    announced: HashSet<String>,
}

impl ApprovalNotifier {
    fn new(handle: NotifyHandle, issuer: Option<String>, device_label: String) -> Self {
        Self {
            handle,
            issuer,
            device_label,
            announced: HashSet::new(),
        }
    }

    fn sync(&mut self, approvals: &HashMap<String, ApprovalRecord>, now: i64) {
        let pending: HashMap<&str, Option<i64>> = pending_operations(approvals, now);
        for (operation_id, expires_at) in &pending {
            if self.announced.contains(*operation_id) {
                continue;
            }
            match ApprovalNotice::new(
                operation_id,
                &self.device_label,
                self.issuer.as_deref(),
                *expires_at,
            ) {
                Ok(notice) => {
                    let _queued = self.handle.notify_pending(notice);
                    self.announced.insert((*operation_id).to_owned());
                }
                Err(error) => tracing::debug!(%error, "approval not announced"),
            }
        }
        let resolved: Vec<String> = self
            .announced
            .iter()
            .filter(|id| !pending.contains_key(id.as_str()))
            .cloned()
            .collect();
        for operation_id in resolved {
            let _queued = self.handle.notify_resolved(&operation_id);
            self.announced.remove(&operation_id);
        }
    }
}

/// Operations awaiting a decision that can still be granted.
fn pending_operations(
    approvals: &HashMap<String, ApprovalRecord>,
    now: i64,
) -> HashMap<&str, Option<i64>> {
    approvals
        .values()
        .filter(|record| record.state == "pending")
        .filter(|record| record.expires_at_unix.is_none_or(|at| at > now))
        .map(|record| (record.operation_id.as_str(), record.expires_at_unix))
        .collect()
}

/// Best-effort, non-identifying host label for the notification body.
fn device_label() -> String {
    ["COMPUTERNAME", "HOSTNAME"]
        .into_iter()
        .find_map(|key| std::env::var(key).ok().filter(|v| !v.trim().is_empty()))
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_default()
}

impl DaemonRuntime {
    /// Start desktop approval notifications when `[notify]` opts in.
    ///
    /// Approvals already pending at startup are recorded as announced, so a
    /// daemon restart does not re-raise them. Must run inside the Tokio runtime.
    pub fn install_approval_notifications(&mut self, cfg: &OwnMeshConfig) {
        if !cfg.notify.desktop_active() {
            return;
        }
        let handle = NotifyHandle::spawn(select_backend());
        tracing::info!(status = ?handle.status(), "desktop approval notifications");
        let issuer = cfg
            .active_instance
            .as_ref()
            .and_then(|active| cfg.instances.iter().find(|i| &i.id == active))
            .map(|instance| instance.base_url.clone());
        let mut notifier = ApprovalNotifier::new(handle, issuer, device_label());
        notifier.announced = pending_operations(&self.approvals, Self::now())
            .into_keys()
            .map(str::to_owned)
            .collect();
        self.approval_notifier = Some(notifier);
    }

    /// Reconcile notifications with the just-persisted approval set.
    pub(super) fn sync_approval_notifications(&mut self) {
        let now = Self::now();
        if let Some(notifier) = self.approval_notifier.as_mut() {
            notifier.sync(&self.approvals, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(operation_id: &str, state: &str, expires: Option<i64>) -> ApprovalRecord {
        serde_json::from_value(serde_json::json!({
            "id": format!("apr_{operation_id}"),
            "operation_id": operation_id,
            "capability": "command.run",
            "state": state,
            "reason": "policy ask",
            "created_at_unix": 1,
            "expires_at_unix": expires,
            "request": { "op": "fs_stat", "path": "a.txt" },
        }))
        .expect("approval record")
    }

    fn approvals(records: &[ApprovalRecord]) -> HashMap<String, ApprovalRecord> {
        records.iter().map(|r| (r.id.clone(), r.clone())).collect()
    }

    #[test]
    fn announces_once_and_resolves_when_pending_ends() {
        let mut notifier = ApprovalNotifier::new(
            NotifyHandle::disabled("test"),
            Some("https://cp.test".into()),
            "laptop".into(),
        );
        let pending = approvals(&[record("op_a", "pending", None)]);
        notifier.sync(&pending, 10);
        notifier.sync(&pending, 11);
        assert_eq!(notifier.announced, HashSet::from(["op_a".to_owned()]));

        notifier.sync(&approvals(&[record("op_a", "approved", None)]), 12);
        assert!(notifier.announced.is_empty());
    }

    #[test]
    fn expired_pending_approvals_are_not_announced() {
        let mut notifier =
            ApprovalNotifier::new(NotifyHandle::disabled("test"), None, String::new());
        notifier.sync(
            &approvals(&[
                record("op_old", "pending", Some(5)),
                record("op_new", "pending", Some(500)),
            ]),
            100,
        );
        assert_eq!(notifier.announced, HashSet::from(["op_new".to_owned()]));
        notifier.sync(&approvals(&[record("op_new", "pending", Some(500))]), 600);
        assert!(
            notifier.announced.is_empty(),
            "expired approval must be dismissed"
        );
    }
}
