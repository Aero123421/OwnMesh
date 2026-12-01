use super::*;
use ownmesh_config::OwnMeshPaths;
use ownmesh_logs::verify_audit_chain;

fn tempdir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

fn audit_path(paths: &OwnMeshPaths) -> PathBuf {
    paths.state_dir.join("logs").join("audit.jsonl")
}

#[test]
fn memory_ring_stays_bounded_while_the_chain_keeps_every_event() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    let before = verify_audit_chain(audit_path(&paths)).unwrap().records;

    for n in 0..AUDIT_RING_CAPACITY + 44 {
        runtime.append_audit("test.event", None, None, None, format!("event {n}"));
    }

    let recent: Vec<_> = runtime.audit.recent().map(|e| e.detail.clone()).collect();
    assert_eq!(recent.len(), AUDIT_RING_CAPACITY);
    assert_eq!(recent.first().map(String::as_str), Some("event 44"));
    let report = verify_audit_chain(audit_path(&paths)).unwrap();
    assert_eq!(report.records, before + AUDIT_RING_CAPACITY as u64 + 44);
    assert_eq!(runtime.audit.health()["write_failures"], 0);
}

#[test]
fn unaudited_policy_change_is_refused_and_leaves_policy_untouched() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    let preset_before = runtime.policy.preset;
    let policy_file = std::fs::read(paths.config_dir.join("policy.toml")).ok();
    runtime.audit.break_writer_for_test();

    let err = runtime
        .handle_policy_preset(Some(serde_json::json!({ "name": "full_access" })))
        .unwrap_err();

    assert!(
        err.to_string().contains("audit record not durable"),
        "{err}"
    );
    assert_eq!(runtime.policy.preset, preset_before);
    assert_eq!(
        std::fs::read(paths.config_dir.join("policy.toml")).ok(),
        policy_file
    );
}

#[test]
fn lockdown_still_engages_when_the_audit_log_is_unavailable() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    runtime.audit.break_writer_for_test();

    runtime.handle_lockdown().unwrap();

    assert!(runtime.lockdown);
    let health = runtime.audit.health();
    assert_eq!(health["available"], false);
    assert_eq!(health["write_failures"], 1);
    // Leaving lockdown widens access, so it is refused without an audit record.
    assert!(runtime.handle_unlock().is_err());
    assert!(runtime.lockdown);
}

#[test]
fn pre_chain_audit_log_is_preserved_beside_the_chain() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let logs = paths.state_dir.join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    #[cfg(unix)]
    for owner_only in [&paths.state_dir, &logs] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(owner_only, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(logs.join("audit.log"), b"{\"legacy\":true}\n").unwrap();

    let _runtime = DaemonRuntime::open(&paths).unwrap();

    assert!(!logs.join("audit.log").exists());
    assert_eq!(
        std::fs::read(logs.join("audit.legacy.log")).unwrap(),
        b"{\"legacy\":true}\n"
    );
    assert!(verify_audit_chain(audit_path(&paths)).is_ok());
}

#[tokio::test]
async fn unaudited_elevated_exec_is_refused_on_dispatch_unlocked() {
    use ownmesh_ipc::{methods, ClientIdentity};
    use ownmesh_policy::{preset_document, AccessPreset};
    use std::sync::Arc;

    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let runtime = Arc::new(tokio::sync::Mutex::new(
        DaemonRuntime::open(&paths).unwrap(),
    ));
    {
        let mut g = runtime.lock().await;
        g.set_policy_for_test(preset_document(AccessPreset::FullAccess));
        g.audit.break_writer_for_test();
    }

    let client = ClientIdentity::new("local-admin", "test");
    let err = super::super::dispatch_unlocked(
        &runtime,
        methods::OPS_EXEC,
        Some(serde_json::json!({
            "program": if cfg!(windows) { "cmd.exe" } else { "echo" },
            "args": if cfg!(windows) { vec!["/C", "echo hi"] } else { vec!["hi"] },
            "elevated": true,
            "idempotency_key": "audit-elevated-refuse-1",
        })),
        &client,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap_err();

    assert!(
        err.to_string().contains("audit record not durable"),
        "{err}"
    );
}
