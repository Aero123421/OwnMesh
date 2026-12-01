//! Emergency lockdown state for [`DaemonRuntime`], split from `runtime.rs`.
//!
//! `lockdown.flag` has two writers: the local `daemon.lockdown` handler and
//! the Agent transport when the control plane signals a global lockdown
//! (WebSocket close `4008`, `control.lockdown`). Both converge on the single
//! in-memory bit here, so policy never reads a stale "unlocked" while the
//! flag on disk says otherwise (#402 P0-2).

use super::{app_error, json, DaemonRuntime, IpcError, IpcResult, Value};
use std::path::Path;
use std::sync::Arc;

pub(super) const LOCKDOWN_FLAG: &str = "lockdown.flag";

/// `true` unless `lockdown.flag` is provably absent. Any other probe failure
/// (permissions, I/O, a dangling entry) fails closed into lockdown.
pub(super) fn lockdown_flag_present(state_dir: &Path) -> bool {
    match std::fs::symlink_metadata(state_dir.join(LOCKDOWN_FLAG)) {
        Ok(_) => true,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

impl DaemonRuntime {
    pub(super) fn persist_lockdown(&self) -> IpcResult<()> {
        let flag = self.paths.state_dir.join(LOCKDOWN_FLAG);
        if self.lockdown {
            // Atomic create/replace so a failed write cannot leave a torn flag.
            ownmesh_config::atomic_write(&flag, b"1").map_err(|e| IpcError::Remote {
                code: app_error::INTERNAL,
                message: format!("failed to persist lockdown flag: {e}"),
            })
        } else {
            match std::fs::remove_file(&flag) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(IpcError::Remote {
                    code: app_error::INTERNAL,
                    message: format!("failed to clear lockdown flag: {e}"),
                }),
            }
        }
    }

    pub(super) fn handle_lockdown(&mut self) -> IpcResult<Value> {
        let previous = self.lockdown;
        let grants_before = self.grants.clone();
        self.lockdown = true;
        self.grants.clear();
        if let Err(e) = self.persist_lockdown() {
            self.lockdown = previous;
            self.grants = grants_before;
            return Err(e);
        }
        if let Err(e) = self.persist_grants() {
            self.grants = grants_before;
            self.lockdown = previous;
            let rollback = self.persist_lockdown().err();
            return Err(match rollback {
                Some(rollback_err) => IpcError::Remote {
                    code: app_error::INTERNAL,
                    message: format!("{e}; also failed to restore lockdown flag: {rollback_err}"),
                },
                None => e,
            });
        }
        self.append_audit(
            "daemon.lockdown",
            None,
            None,
            Some("deny"),
            "lockdown on; grants cleared",
        );
        Ok(json!({ "lockdown": true, "grants_cleared": true }))
    }

    pub(super) fn handle_unlock(&mut self) -> IpcResult<Value> {
        self.append_critical_audit("daemon.unlock", None, None, Some("allow"), "lockdown off")?;
        let previous = self.lockdown;
        self.lockdown = false;
        if let Err(e) = self.persist_lockdown() {
            self.lockdown = previous;
            return Err(e);
        }
        // The transport stopped when lockdown began; bring it back (#413 P1).
        self.request_transport_reload();
        Ok(json!({ "lockdown": false }))
    }

    /// Converge the in-memory bit with a control-plane lockdown the Agent
    /// transport already persisted. Fail-closed: memory flips first, grants
    /// are dropped, and a missing flag (the transport's write failed) is
    /// re-persisted best-effort so a restart stays locked.
    pub fn enter_lockdown_from_containment(&mut self) {
        if self.lockdown {
            return;
        }
        self.lockdown = true;
        self.grants.clear();
        let grants = self.persist_grants().err();
        let flag = (!lockdown_flag_present(&self.paths.state_dir))
            .then(|| self.persist_lockdown().err())
            .flatten();
        if grants.is_some() || flag.is_some() {
            tracing::error!(
                ?grants,
                ?flag,
                "control-plane lockdown persisted only in memory"
            );
        }
        self.append_audit(
            "daemon.lockdown",
            None,
            None,
            Some("deny"),
            "control-plane lockdown; grants cleared",
        );
    }

    /// Wire the daemon's transport supervisor wake-up.
    pub fn install_transport_reload(&mut self, notify: Arc<tokio::sync::Notify>) {
        self.transport_reload = Some(notify);
    }

    /// Ask the supervisor to rebuild the Agent transport from current local
    /// credentials. Coalescing and fire-and-forget; a no-op without a daemon.
    pub(super) fn request_transport_reload(&self) {
        if let Some(notify) = &self.transport_reload {
            notify.notify_one();
        }
    }

    pub(super) fn handle_reload_transport(&self) -> Value {
        self.request_transport_reload();
        json!({ "reload_requested": self.transport_reload.is_some() })
    }
}

#[cfg(test)]
mod tests {
    use super::{lockdown_flag_present, DaemonRuntime};
    use std::sync::Arc;

    /// #413 P1: lifting lockdown wakes the transport supervisor so the Agent
    /// reconnects without a daemon restart; entering lockdown does not.
    #[tokio::test]
    async fn unlock_requests_a_transport_reload() {
        let base = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(base.path(), mode).unwrap();
        }
        let paths = ownmesh_config::OwnMeshPaths::for_base(base.path());
        paths.ensure_layout().unwrap();
        let mut runtime = DaemonRuntime::open(&paths).unwrap();
        let reload = Arc::new(tokio::sync::Notify::new());
        runtime.install_transport_reload(Arc::clone(&reload));
        let woken = || {
            let reload = Arc::clone(&reload);
            async move {
                tokio::time::timeout(std::time::Duration::from_millis(50), reload.notified())
                    .await
                    .is_ok()
            }
        };
        runtime.enter_lockdown_from_containment();
        assert!(runtime.lockdown && lockdown_flag_present(&paths.state_dir));
        assert!(!woken().await, "lockdown must not restart the transport");
        runtime.handle_unlock().unwrap();
        assert!(!runtime.lockdown && !lockdown_flag_present(&paths.state_dir));
        assert!(woken().await, "unlock wakes the supervisor");
        assert_eq!(runtime.handle_reload_transport()["reload_requested"], true);
        assert!(woken().await);
    }

    #[test]
    fn lockdown_probe_fails_closed_on_anything_but_not_found() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!lockdown_flag_present(dir.path()));
        std::fs::write(dir.path().join(super::LOCKDOWN_FLAG), b"{not json").unwrap();
        assert!(lockdown_flag_present(dir.path()));
        // A state dir that is a file cannot be probed: fail closed.
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").unwrap();
        assert!(lockdown_flag_present(&file));
    }
}
