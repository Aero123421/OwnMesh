//! Regression tests for session hardening (#325, #332).

use super::*;
use ownmesh_config::OwnMeshPaths;

fn tempdir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

#[tokio::test]
async fn uninvited_remote_principal_cannot_self_attach_then_claim_a_released_seat() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    let now = DaemonRuntime::now();
    let owner = ClientIdentity::new("client:remote:tenant_a:owner", "test");
    let intruder = ClientIdentity::new("client:remote:tenant_a:intruder", "test");
    let id = runtime
        .sessions
        .open(SessionKind::Pty, "shared", owner.client_name.clone(), now)
        .unwrap()
        .id;
    // The seat is free, as after a detach or lease expiry.
    runtime
        .sessions
        .release_controller(&id, &owner.client_name, now)
        .unwrap();

    for role in ["observer", "controller"] {
        let attach = json!({ "id": id, "role": role });
        assert!(
            runtime
                .handle_session_attach(Some(attach), &intruder)
                .is_err(),
            "{role} attach without an invitation must be refused"
        );
    }
    assert!(runtime
        .handle_session_claim(Some(json!({ "id": id })), &intruder)
        .await
        .is_err());
    let session = runtime.sessions.get(&id).unwrap();
    assert!(session.controller.is_none());
    assert!(!session.observers.contains(&intruder.client_name));

    // The released controller is still a reader and may take the seat back.
    let attached = runtime
        .handle_session_attach(Some(json!({ "id": id, "role": "controller" })), &owner)
        .unwrap();
    assert_eq!(attached["role"], "controller");
}

#[tokio::test]
async fn terminate_all_never_drops_a_live_persistent_sidecar_from_the_registry() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    let now = DaemonRuntime::now();
    let owner = ClientIdentity::new("owner", "test");
    let embedded = runtime
        .sessions
        .open(SessionKind::Pty, "embedded", "owner", now)
        .unwrap()
        .id;
    let persistent = runtime
        .sessions
        .open(SessionKind::Pty, "persistent", "owner", now)
        .unwrap()
        .id;
    // A provably live child: this test process, with its real birth id.
    let pid = std::process::id();
    let birth = ownmesh_ipc::running_process_birth_id(pid).unwrap();
    runtime
        .sessions
        .set_sidecar_host_binding(
            &persistent,
            Some(SidecarHostBinding {
                device_id: "dev_test".into(),
                workspace_id: "ws_default".into(),
                owner_principal: "owner".into(),
                host_nonce: "nonce".into(),
                controller_epoch: 1,
                binding_expires_unix: now + 600,
                host_expires_unix: now + 600,
                child_pid: Some(pid),
                child_process_birth: birth,
            }),
        )
        .unwrap();

    // No supervisor can start in the test binary's directory, and the child
    // is alive, so the sidecar must be refused rather than silently forgotten.
    let err = runtime
        .handle_session_terminate(Some(json!({ "all": true })), &owner)
        .await
        .unwrap_err();

    assert!(err.to_string().contains("still alive"), "{err}");
    assert!(runtime.sessions.get(&persistent).is_ok());
    assert!(
        runtime.sessions.get(&embedded).is_err(),
        "embedded session terminated"
    );
}

#[tokio::test]
async fn session_write_keeps_stdin_out_of_the_replay_ring() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    // Interactive shells are only offered outside the workspace-confined presets.
    runtime.set_policy_for_test(ownmesh_policy::preset_document(
        ownmesh_policy::AccessPreset::FullUserAccess,
    ));
    let owner = ClientIdentity::new("owner", "test");
    let opened = runtime
        .handle_session_open(Some(json!({ "title": "stdin", "kind": "pty" })), &owner)
        .await
        .unwrap();
    let id = opened["id"].as_str().unwrap().to_owned();

    let written = runtime
        .handle_session_write(Some(json!({ "id": id, "data": "hunter2\n" })), &owner)
        .await
        .unwrap();

    assert_eq!(written["bytes"], 8);
    assert!(written.get("chunk").is_none());
    let state = runtime.session_state_for_test().to_string();
    assert!(!state.contains("stdin-accepted"), "{state}");
    runtime.stop_live_host_for_test(&id);
}
