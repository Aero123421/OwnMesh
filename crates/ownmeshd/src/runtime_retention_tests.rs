use super::*;
use crate::runtime::PendingRequest;
use serde_json::json;

const NOW: i64 = 1_900_000_000;

fn approval(id: &str, state: &str, decided_at: Option<i64>) -> (String, ApprovalRecord) {
    let record = ApprovalRecord {
        id: id.into(),
        operation_id: format!("op_{id}"),
        capability: "filesystem.read".into(),
        state: state.into(),
        reason: "test".into(),
        created_at_unix: NOW - 10 * DECIDED_APPROVAL_TTL_SECS,
        decided_at_unix: decided_at,
        expires_at_unix: None,
        target_payload_hash: None,
        matched_rule_id: None,
        requester_principal: "requester".into(),
        facts: None,
        request: PendingRequest::FsList(serde_json::from_value(json!({ "path": "." })).unwrap()),
        result: None,
        decided_by_principal: None,
    };
    (id.to_owned(), record)
}

fn grant(id: &str, expires_unix: i64) -> StoredGrant {
    serde_json::from_value(json!({
        "id": id,
        "capability": "filesystem.read",
        "principal_id": "principal",
        "expires_unix": expires_unix,
    }))
    .unwrap()
}

#[test]
fn decided_approvals_expire_but_pending_and_executing_never_do() {
    let stale = NOW - DECIDED_APPROVAL_TTL_SECS;
    let mut approvals: HashMap<_, _> = [
        approval("old_approved", "approved", Some(stale)),
        approval("old_denied", "denied", Some(stale)),
        approval("fresh_denied", "denied", Some(NOW - 60)),
        // Created long ago but undecided: fail-closed markers stay.
        approval("old_pending", "pending", None),
        approval("old_executing", "executing", Some(stale)),
    ]
    .into_iter()
    .collect();

    assert_eq!(prune_decided_approvals(&mut approvals, NOW), 2);
    let mut kept: Vec<_> = approvals.keys().map(String::as_str).collect();
    kept.sort_unstable();
    assert_eq!(kept, ["fresh_denied", "old_executing", "old_pending"]);
}

#[test]
fn decided_approvals_beyond_the_cap_drop_oldest_first() {
    let mut approvals: HashMap<_, _> = (0..MAX_DECIDED_APPROVALS + 40)
        .map(|n| {
            approval(
                &format!("apr_{n:04}"),
                "approved",
                Some(NOW - 1_000 + n as i64),
            )
        })
        .chain([approval("pending", "pending", None)])
        .collect();

    assert_eq!(prune_decided_approvals(&mut approvals, NOW), 40);
    assert_eq!(approvals.len(), MAX_DECIDED_APPROVALS + 1);
    assert!(approvals.contains_key("pending"));
    assert!(
        !approvals.contains_key("apr_0039"),
        "oldest decided go first"
    );
    assert!(approvals.contains_key("apr_0040"));
}

#[test]
fn only_expired_grants_are_pruned() {
    let mut grants = vec![
        grant("expired", NOW - 1),
        grant("boundary", NOW),
        grant("live", NOW + 1),
    ];
    assert_eq!(prune_expired_grants(&mut grants, NOW), 2);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].id(), "live");
}

#[test]
fn decided_approvals_with_large_results_stay_within_the_load_budget() {
    let result = json!({ "stdout": "x".repeat(8 * 1024) });
    let mut approvals: HashMap<_, _> = (0..MAX_DECIDED_APPROVALS)
        .map(|n| {
            let (id, mut record) = approval(
                &format!("apr_{n:04}"),
                "approved",
                Some(NOW - 1_000 + n as i64),
            );
            record.result = Some(result.clone());
            (id, record)
        })
        .collect();

    assert!(prune_decided_approvals(&mut approvals, NOW) > 0);
    let bytes = serde_json::to_vec(&approvals).unwrap().len();
    assert!(bytes <= MAX_DECIDED_APPROVAL_BYTES + 64 * 1024, "{bytes}");
    assert!(
        approvals.contains_key(&format!("apr_{:04}", MAX_DECIDED_APPROVALS - 1)),
        "newest decided record is kept"
    );
    assert!(!approvals.contains_key("apr_0000"), "oldest go first");
}

fn owner_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

#[tokio::test]
async fn f01_oversized_pending_write_is_rejected_before_persist_and_daemon_reopens() {
    let dir = owner_tempdir();
    let paths = ownmesh_config::OwnMeshPaths::for_base(dir.path());
    let mut rt = crate::runtime::DaemonRuntime::open(&paths).unwrap();
    let client = ownmesh_ipc::ClientIdentity::new("remote-client", env!("CARGO_PKG_VERSION"));
    let target = paths.state_dir.join("workspace").join("big.txt");

    // 80 KiB payload triggers Ask under Recommended policy; must be rejected
    // BEFORE persisting to approvals.json so the daemon never bricks restart.
    let err = rt
        .dispatch(
            ownmesh_ipc::methods::OPS_FS_WRITE,
            Some(json!({
                "workspace_id": "ws_default",
                "path": "big.txt",
                "content": "A".repeat(81_920),
            })),
            &client,
        )
        .await
        .expect_err("80 KiB pending approval must exceed 64 KiB entry budget");
    let msg = err.to_string();
    assert!(
        msg.contains("storage budget") || msg.contains("byte budget"),
        "unexpected error: {msg}"
    );
    assert!(!target.exists(), "oversized write must not execute");

    // A write whose JSON-escaped form exceeds 64 KiB (even though raw UTF-8
    // bytes are under 64 KiB) is also caught by the serialized budget check.
    let err_escaped = rt
        .dispatch(
            ownmesh_ipc::methods::OPS_FS_WRITE,
            Some(json!({
                "workspace_id": "ws_default",
                "path": "big.txt",
                "content": "\"".repeat(40_000),
            })),
            &client,
        )
        .await
        .expect_err("JSON-escaped 40k quotes (~80 KiB) must be rejected");
    assert!(err_escaped.to_string().contains("byte budget"));

    // A small pending write persists cleanly and survives daemon reopen.
    let ok = rt
        .dispatch(
            ownmesh_ipc::methods::OPS_FS_WRITE,
            Some(json!({
                "workspace_id": "ws_default",
                "path": "big.txt",
                "content": "small-ok",
            })),
            &client,
        )
        .await
        .expect("small pending write must enqueue cleanly");
    assert_eq!(ok["approval_required"], json!(true));
    let approval_id = ok["approval_id"].as_str().unwrap().to_owned();
    drop(rt);

    let reopened = crate::runtime::DaemonRuntime::open(&paths)
        .expect("daemon must reopen cleanly after rejected oversized + accepted small approval");
    assert!(reopened.approval_exists_for_test(&approval_id));
}

#[test]
fn f01_decided_approval_large_result_is_compacted_within_budget() {
    let (id, mut record) = approval("apr_big_res", "approved", Some(NOW));
    record.result = Some(json!({ "stdout": "Z".repeat(96 * 1024) }));
    assert!(validate_approval_entry_budget(&id, &record).is_err());

    compact_decided_approval_result(&id, &mut record);
    assert!(validate_approval_entry_budget(&id, &record).is_ok());
    let compacted = record.result.as_ref().unwrap();
    assert_eq!(compacted["truncated_for_approval_store"], json!(true));
    assert_eq!(compacted["operation_id"], json!(record.operation_id));
}

#[test]
fn f01_startup_quarantines_legacy_oversized_entry_without_bricking_daemon() {
    let dir = owner_tempdir();
    let paths = ownmesh_config::OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();

    let (good_id, good_rec) = approval("apr_good", "pending", None);
    let (bad_id, mut bad_rec) = approval("apr_legacy_big", "pending", None);
    bad_rec.request = PendingRequest::FsWrite(
        serde_json::from_value(json!({
            "path": "/tmp/legacy.txt",
            "content": "X".repeat(81_920),
        }))
        .unwrap(),
    );
    let mut map = HashMap::new();
    map.insert(good_id.clone(), good_rec);
    map.insert(bad_id.clone(), bad_rec);
    let approvals_path = paths
        .state_dir
        .join(super::super::state_inventory::APPROVALS_FILE);
    std::fs::write(&approvals_path, serde_json::to_vec_pretty(&map).unwrap()).unwrap();

    let reopened = crate::runtime::DaemonRuntime::open(&paths)
        .expect("legacy oversized approval entry must be quarantined instead of bricking startup");
    assert!(reopened.approval_exists_for_test(&good_id));
    assert!(
        !reopened.approval_exists_for_test(&bad_id),
        "oversized entry must not remain active/pending"
    );
    let quarantined_path = paths
        .state_dir
        .join(super::super::state_inventory::APPROVALS_QUARANTINED_FILE);
    assert!(quarantined_path.is_file(), "quarantine record written");
    let qtext = std::fs::read_to_string(&quarantined_path).unwrap();
    assert!(qtext.contains(&bad_id), "{qtext}");
}
