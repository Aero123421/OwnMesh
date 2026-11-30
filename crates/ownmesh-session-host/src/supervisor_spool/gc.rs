use super::{valid_session_id, OwnerSpool, SPOOL_FILE, STDERR_SPOOL_FILE};
use ownmesh_ipc::prepare_owner_only_state_dir;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

impl OwnerSpool {
    /// Reclaim payloads only. The directory, claim, manifest and exact terminal
    /// receipt are tombstones: removing them would permit duplicate spawns or
    /// make a committed termination impossible to acknowledge after reply loss.
    pub(crate) fn prune_output(&self) -> Result<(), String> {
        prune_output(&self.dir)
    }

    /// Retry cleanup for receipts left behind by a sidecar crash. Do not use
    /// directory age, lease expiry, or mere absence from memory as proof of death.
    pub(crate) fn collect_terminated_output(root: &Path) -> Result<(), String> {
        match root.symlink_metadata() {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.to_string()),
            Ok(_) => {}
        }
        prepare_owner_only_state_dir(root).map_err(|e| format!("attest spool root: {e}"))?;
        for entry in fs::read_dir(root).map_err(|e| format!("enumerate spool root: {e}"))? {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            let id = entry.file_name();
            let Some(id) = id.to_str().filter(|id| valid_session_id(id)) else {
                continue;
            };
            // A missing or invalid receipt never authorizes cleanup.
            if matches!(Self::termination_receipt(root, id), Ok(Some(_))) {
                prune_output(&entry.path())?;
            }
        }
        Ok(())
    }
}

fn prune_output(dir: &Path) -> Result<(), String> {
    prepare_owner_only_state_dir(dir).map_err(|e| format!("attest retired spool: {e}"))?;
    for name in [SPOOL_FILE, STDERR_SPOOL_FILE] {
        match fs::remove_file(dir.join(name)) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(format!("remove retired spool output: {error}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostManifest;

    #[test]
    fn gc_reclaims_only_confirmed_terminal_payloads() {
        let root = tempfile::tempdir().unwrap();
        let create = |id| {
            let manifest = HostManifest::new(id, "dev", "ws", "owner", 1, 10, 20).unwrap();
            let spool = OwnerSpool::create(root.path(), manifest).unwrap();
            spool.append(b"output").unwrap();
            spool
        };
        let active = create("ses_active");
        let retired = create("ses_retired");
        let stderr = OwnerSpool::create_stderr(root.path(), "ses_retired").unwrap();
        stderr.append(b"stderr").unwrap();
        retired.record_termination("transition", "digest").unwrap();
        OwnerSpool::collect_terminated_output(root.path()).unwrap();
        assert_eq!(active.read_page(0, 8).unwrap().bytes, b"output");
        assert!(!retired.dir.join(SPOOL_FILE).exists());
        assert!(!retired.dir.join(STDERR_SPOOL_FILE).exists());
        assert!(OwnerSpool::termination_receipt(root.path(), "ses_retired")
            .unwrap()
            .is_some());
        assert!(OwnerSpool::create(root.path(), retired.manifest().clone()).is_err());
        OwnerSpool::collect_terminated_output(root.path()).unwrap();
    }
}
