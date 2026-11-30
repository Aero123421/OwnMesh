//! Idle reclamation of expired transfer plaintext and state.
//!
//! Every transfer operation enforces expiry itself; this task also removes
//! durable parts and snapshots when no further request arrives. Once a pass
//! leaves nothing that could expire, the task parks until the next
//! `transfer.*` dispatch instead of rescanning an empty store (#360).

use crate::runtime::DaemonRuntime;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex};

pub(super) fn spawn_transfer_cleanup(
    runtime: Arc<Mutex<DaemonRuntime>>,
    mut shutdown: watch::Receiver<bool>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let activity = runtime.lock().await.transfer_activity();
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => {
                    let idle = {
                        let mut guard = runtime.lock().await;
                        match guard.cleanup_expired_transfers() {
                            Ok(_) => guard.transfer_state_idle(),
                            Err(error) => {
                                // Cleanup is deliberately retryable: a transient disk
                                // failure must not terminate the policy/IPC service.
                                tracing::error!(error = %error, "idle transfer cleanup failed");
                                false
                            }
                        }
                    };
                    if idle {
                        tokio::select! {
                            changed = shutdown.changed() => {
                                if changed.is_err() || *shutdown.borrow() {
                                    return;
                                }
                            }
                            () = activity.notified() => {}
                        }
                        ticker.reset();
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_config::OwnMeshPaths;
    use ownmesh_ipc::ClientIdentity;
    use ownmesh_transfer::{
        ChunkSink, JournalLimits, JournalStore, PartFileSink, TransferBinding, TransferGrant,
        TransferPlan,
    };
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;

    fn tempdir() -> std::io::Result<tempfile::TempDir> {
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(dir)
    }

    /// Write a received private part whose journal expires within a second.
    fn plant_expiring_part(paths: &OwnMeshPaths) -> PathBuf {
        let store = JournalStore::open(paths.state_dir.join("transfers"), JournalLimits::default())
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let bytes = b"expired plaintext";
        let plan = TransferPlan::from_verified(
            TransferBinding {
                tenant_id: "tenant".into(),
                source_principal_id: "source".into(),
                destination_principal_id: "destination".into(),
                source_device_id: "source-device".into(),
                destination_device_id: "destination-device".into(),
                source_workspace_id: "source-workspace".into(),
                destination_workspace_id: "destination-workspace".into(),
                source_relative_path: "source.bin".into(),
                destination_relative_path: "destination.bin".into(),
            },
            TransferGrant {
                grant_id: "grant".into(),
                operation_id: "operation".into(),
                payload_sha256: "a".repeat(64),
                // The journal below is the expiry boundary under test. Keep
                // the enclosing grant live long enough that a loaded Windows
                // CI runner cannot expire it while this fixture is prepared.
                expires_at_unix: now + 300,
            },
            bytes.len() as u64,
            hex::encode(Sha256::digest(bytes)),
        )
        .unwrap();
        store.save_plan(&plan).unwrap();
        let lease = store.acquire(&plan, now, now + 1).unwrap();
        let journal = store
            .claim(&lease, &plan, "owner", 1, 1, now, now + 1)
            .unwrap();
        let mut sink = PartFileSink::create(&store, &plan, 1, 0).unwrap();
        sink.write_chunk(0, bytes).unwrap();
        let part = sink.path().to_path_buf();
        drop(sink);
        store.save(&lease, &journal).unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), bytes);
        part
    }

    #[tokio::test]
    async fn idle_cleanup_removes_expired_transfer_plaintext_without_a_transfer_api_call() {
        let dir = tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        let runtime = Arc::new(Mutex::new(DaemonRuntime::open(&paths).unwrap()));
        let part = plant_expiring_part(&paths);

        // No transfer RPC is made after this point. The idle task alone must
        // acquire the same runtime mutex and delete the expired plaintext.
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = spawn_transfer_cleanup(runtime, shutdown_rx, Duration::from_millis(10));
        tokio::time::timeout(Duration::from_secs(1), async {
            while part.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("idle cleanup must remove the expired private part");
        let _ = shutdown.send(true);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn idle_cleanup_parks_on_an_empty_store_until_a_transfer_dispatch() {
        let dir = tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        let runtime = Arc::new(Mutex::new(DaemonRuntime::open(&paths).unwrap()));
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task =
            spawn_transfer_cleanup(Arc::clone(&runtime), shutdown_rx, Duration::from_millis(10));
        // The first pass finds an empty store and parks. State that appears
        // without a transfer dispatch is not rescanned on the 10ms ticker.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let part = plant_expiring_part(&paths);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            part.exists(),
            "parked cleanup must not rescan on its ticker"
        );

        // Any `transfer.*` dispatch wakes it, whatever the request's outcome.
        let owner = ClientIdentity::new("owner", "test");
        let _ = runtime
            .lock()
            .await
            .dispatch("transfer.list", None, &owner)
            .await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while part.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a transfer dispatch must wake the parked cleanup");
        let _ = shutdown.send(true);
        task.await.unwrap();
    }
}
