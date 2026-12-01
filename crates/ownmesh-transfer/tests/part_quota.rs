//! Receiver `.part` quota, claim-time expiry sweep, and relative path rules.

use ownmesh_transfer::{
    JournalLimits, JournalStore, TransferBinding, TransferError, TransferGrant, TransferPlan,
};

/// Owner-only tempdir; the store's custody checks reject group/world-writable
/// ancestors, so pin mode 0700 regardless of umask.
fn tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn binding() -> TransferBinding {
    TransferBinding {
        tenant_id: "tenant-a".into(),
        source_principal_id: "user-a".into(),
        destination_principal_id: "user-b".into(),
        source_device_id: "device-a".into(),
        destination_device_id: "device-b".into(),
        source_workspace_id: "workspace-a".into(),
        destination_workspace_id: "workspace-b".into(),
        source_relative_path: "input.bin".into(),
        destination_relative_path: "output.bin".into(),
    }
}

fn grant() -> TransferGrant {
    TransferGrant {
        grant_id: "grant-1".into(),
        operation_id: "operation-1".into(),
        payload_sha256: "a".repeat(64),
        expires_at_unix: u64::MAX,
    }
}

/// A plan that only declares its size. No part bytes are ever written, so a
/// quota decision here can only come from declared sizes.
fn declared_plan(size_bytes: u64) -> TransferPlan {
    TransferPlan::from_verified(binding(), grant(), size_bytes, format!("{size_bytes:064x}"))
        .unwrap()
}

fn store_with_part_quota(dir: &tempfile::TempDir, max_part_bytes: u64) -> JournalStore {
    let limits = JournalLimits {
        max_part_bytes,
        ..JournalLimits::default()
    };
    JournalStore::open(dir.path().join("state"), limits).unwrap()
}

fn claim(
    store: &JournalStore,
    plan: &TransferPlan,
    fence: u64,
    now: u64,
    expires: u64,
) -> Result<u64, TransferError> {
    let lease = store.acquire_for_fence(plan, now, 9_000, fence, fence)?;
    store
        .claim(&lease, plan, "owner-a", fence, fence, now, expires)
        .map(|journal| journal.epoch())
}

#[test]
fn fresh_claim_over_declared_part_quota_fails_closed() {
    let dir = tempdir();
    let store = store_with_part_quota(&dir, 100);
    let large = declared_plan(60);
    assert_eq!(claim(&store, &large, 1, 1, 9_000), Ok(1));

    assert_eq!(
        claim(&store, &declared_plan(50), 1, 1, 9_000),
        Err(TransferError::JournalQuotaExceeded)
    );
    assert_eq!(claim(&store, &declared_plan(40), 1, 1, 9_000), Ok(1));
    // The quota admits new journals only; a live transfer can still advance
    // its fence while the store is full.
    assert_eq!(claim(&store, &large, 2, 1, 9_000), Ok(2));
}

#[test]
fn claim_sweeps_expired_journals_before_charging_the_quota() {
    let dir = tempdir();
    let store = store_with_part_quota(&dir, 100);
    let expiring = declared_plan(60);
    let waiting = declared_plan(50);
    assert_eq!(claim(&store, &expiring, 1, 1, 10), Ok(1));
    assert_eq!(
        claim(&store, &waiting, 1, 5, 9_000),
        Err(TransferError::JournalQuotaExceeded)
    );

    assert_eq!(claim(&store, &waiting, 1, 10, 9_000), Ok(1));
    assert!(store.load(&expiring).unwrap().is_none());
}

#[test]
fn own_expired_journal_is_a_stale_fence_not_a_fresh_restart() {
    let dir = tempdir();
    let store = JournalStore::open(dir.path().join("state"), JournalLimits::default()).unwrap();
    let plan = declared_plan(8);
    assert_eq!(claim(&store, &plan, 3, 1, 10), Ok(3));

    // A replay of the original generation after expiry must not be able to
    // sweep the journal and restart the plan at a lower epoch and fence.
    let lease = store.acquire(&plan, 10, 9_000).unwrap();
    assert_eq!(
        store
            .claim(&lease, &plan, "owner-a", 1, 1, 10, 9_000)
            .unwrap_err(),
        TransferError::StaleFence
    );
    assert_eq!(store.load(&plan).unwrap().unwrap().epoch(), 3);
}

#[test]
fn journal_without_declared_size_blocks_fresh_claims_until_reclaimed() {
    let dir = tempdir();
    let store = store_with_part_quota(&dir, 100);
    let legacy = declared_plan(60);
    assert_eq!(claim(&store, &legacy, 1, 1, 9_000), Ok(1));
    let path = store.root().join(format!(".{}.json", legacy.id()));
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record
        .as_object_mut()
        .unwrap()
        .remove("size_bytes")
        .unwrap();
    ownmesh_ipc::remove_owner_only_file(&path).unwrap();
    ownmesh_ipc::create_owner_only_file_new(&path, &serde_json::to_vec(&record).unwrap()).unwrap();

    let small = declared_plan(1);
    assert_eq!(
        claim(&store, &small, 1, 1, 9_000),
        Err(TransferError::JournalQuotaExceeded)
    );
    assert_eq!(claim(&store, &legacy, 2, 1, 9_000), Ok(2));
    assert_eq!(claim(&store, &small, 1, 1, 9_000), Ok(1));
}

#[test]
fn corrupt_sibling_journal_fails_a_fresh_claim_closed() {
    let dir = tempdir();
    let store = store_with_part_quota(&dir, 100);
    let corrupt = declared_plan(2);
    let path = store.root().join(format!(".{}.json", corrupt.id()));
    ownmesh_ipc::create_owner_only_file_new(&path, b"not-json").unwrap();

    assert_eq!(
        claim(&store, &declared_plan(1), 1, 1, 9_000),
        Err(TransferError::CorruptJournal)
    );
}

#[test]
fn backslash_relative_paths_are_rejected_on_every_os() {
    for (source, destination, field) in [
        ("dir\\input.bin", "output.bin", "source_relative_path"),
        ("input.bin", "a\\..\\..\\b", "destination_relative_path"),
    ] {
        let binding = TransferBinding {
            source_relative_path: source.into(),
            destination_relative_path: destination.into(),
            ..binding()
        };
        let expected = TransferError::InvalidBinding(field.into());
        assert_eq!(binding.validate().unwrap_err(), expected);
        assert_eq!(
            TransferPlan::from_verified(binding, grant(), 1, "b".repeat(64)).unwrap_err(),
            expected
        );
    }
}
