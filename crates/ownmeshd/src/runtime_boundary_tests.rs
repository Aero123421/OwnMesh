//! Security regressions for the workspace-registry policy gate and the
//! transfer local-policy gate.

use super::super::runtime_sandbox::ProtectedTrees;
use super::super::*;
use super::admit_workspace_root;
use ownmesh_config::OwnMeshPaths;

fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn local() -> ClientIdentity {
    ClientIdentity::new("client:local:test", "test")
}

fn remote() -> ClientIdentity {
    ClientIdentity::new("client:remote:tenant_a:principal_a", "test")
}

/// A device policy with no write allowance: reads only, everything else falls
/// through to the custom preset's default deny.
fn read_only_policy() -> PolicyDocument {
    PolicyDocument {
        preset: AccessPreset::Custom,
        note: Some("read-only device".into()),
        rules: vec![PolicyRule {
            id: "ro-allow-read".into(),
            decision: Decision::Allow,
            priority: 10,
            capability: "filesystem.read".into(),
            when_elevated: None,
            when_kind: None,
            path_prefix: None,
            program_equals: None,
            when_tag: None,
            description: Some("allow reads".into()),
        }],
    }
}

fn error_code<T: std::fmt::Debug>(result: IpcResult<T>) -> (i64, String) {
    match result {
        Err(IpcError::Remote { code, message }) => (code, message),
        other => panic!("expected a remote error, got {other:?}"),
    }
}

fn policy_denied<T: std::fmt::Debug>(result: IpcResult<T>) -> String {
    let (code, message) = error_code(result);
    assert_eq!(code, app_error::POLICY_DENIED, "{message}");
    message
}

fn mkdir(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).unwrap();
    path.to_path_buf()
}

#[tokio::test]
async fn read_only_policy_refuses_workspace_add_update_and_remove() {
    let dir = private_tempdir();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    let existing = mkdir(&dir.path().join("existing"));
    let fresh = mkdir(&dir.path().join("fresh"));
    runtime
        .upsert_workspace(WorkspaceEntry {
            id: "ws_existing".into(),
            root: existing,
            label: Some("before".into()),
            generation: String::new(),
        })
        .unwrap();
    runtime.set_policy_for_test(read_only_policy());
    let before = runtime.workspaces.clone();

    for (method, params) in [
        (
            ops_methods::WORKSPACE_ADD,
            json!({ "path": fresh, "id": "ws_fresh" }),
        ),
        (
            ops_methods::WORKSPACE_UPDATE,
            json!({ "id": "ws_existing", "label": "after" }),
        ),
        (
            ops_methods::WORKSPACE_UPDATE,
            json!({ "id": "ws_existing", "path": fresh }),
        ),
        (
            ops_methods::WORKSPACE_REMOVE,
            json!({ "id": "ws_existing" }),
        ),
    ] {
        for client in [local(), remote()] {
            let message = policy_denied(
                runtime
                    .dispatch(method, Some(params.clone()), &client)
                    .await,
            );
            assert!(message.contains("default deny"), "{method}: {message}");
        }
    }
    assert_eq!(
        runtime.workspaces, before,
        "a refused mutation changed nothing"
    );

    // The refusal came from policy: the same add succeeds once writes are allowed.
    runtime.set_policy_for_test(preset_document(AccessPreset::Recommended));
    runtime
        .dispatch(
            ops_methods::WORKSPACE_ADD,
            Some(json!({ "path": fresh, "id": "ws_fresh" })),
            &local(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn workspace_add_never_overwrites_the_default_or_a_registered_id() {
    let dir = private_tempdir();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    runtime.set_policy_for_test(preset_document(AccessPreset::FullAccess));
    let first = mkdir(&dir.path().join("first"));
    let second = mkdir(&dir.path().join("second"));
    runtime
        .dispatch(
            ops_methods::WORKSPACE_ADD,
            Some(json!({ "path": first, "id": "ws_repo" })),
            &local(),
        )
        .await
        .unwrap();
    let before = runtime.workspaces.clone();

    for params in [
        json!({ "path": second, "id": "ws_default" }),
        json!({ "path": second, "id": "default" }),
        json!({ "path": second, "id": "ws_repo" }),
    ] {
        for client in [local(), remote()] {
            let (code, message) = error_code(
                runtime
                    .dispatch(ops_methods::WORKSPACE_ADD, Some(params.clone()), &client)
                    .await,
            );
            assert_eq!(code, app_error::CONFLICT, "{params}: {message}");
        }
    }
    // Re-adding a path derives the same id, which is already registered.
    runtime
        .dispatch(
            ops_methods::WORKSPACE_ADD,
            Some(json!({ "path": second })),
            &local(),
        )
        .await
        .unwrap();
    let (code, _) = error_code(
        runtime
            .dispatch(
                ops_methods::WORKSPACE_ADD,
                Some(json!({ "path": second })),
                &local(),
            )
            .await,
    );
    assert_eq!(code, app_error::CONFLICT);
    let default = |workspaces: &[WorkspaceEntry]| {
        workspaces
            .iter()
            .find(|w| w.id == "ws_default")
            .cloned()
            .unwrap()
    };
    assert_eq!(default(&runtime.workspaces), default(&before));
    assert_eq!(
        runtime
            .workspaces
            .iter()
            .find(|w| w.id == "ws_repo")
            .unwrap()
            .root,
        first
    );
}

#[test]
fn workspace_roots_exclude_filesystem_roots_home_and_protected_trees() {
    let dir = private_tempdir();
    let home = mkdir(&dir.path().join("home"));
    mkdir(&home.join(".ssh"));
    mkdir(&home.join(".aws"));
    mkdir(&home.join(".config").join("ownmesh"));
    let app = mkdir(&home.join("projects").join("app"));
    let paths = OwnMeshPaths::for_base(dir.path().join("daemon"));
    paths.ensure_layout().unwrap();
    let protected = ProtectedTrees::new(&paths, Some(&home));
    let admit = |path: &Path| admit_workspace_root(&path.to_string_lossy(), &protected);

    let filesystem_root = if cfg!(windows) { "C:\\" } else { "/" };
    for refused in [
        PathBuf::from(filesystem_root),
        dir.path().to_path_buf(),
        home.clone(),
        home.join(".ssh"),
        home.join(".ssh").join("keys"),
        home.join(".aws"),
        home.join(".gnupg"),
        home.join(".config").join("ownmesh"),
        paths.state_dir.clone(),
        paths.state_dir.join("keystore"),
        paths.config_dir.clone(),
    ] {
        let message = policy_denied(admit(&refused));
        assert!(
            message.contains("filesystem root") || message.contains("$HOME"),
            "{}: {message}",
            refused.display()
        );
    }

    let missing = home.join("projects").join("missing");
    let plain_file = home.join("projects").join("notes.txt");
    std::fs::write(&plain_file, b"x").unwrap();
    for invalid in [
        PathBuf::from("relative/path"),
        home.join("projects")
            .join("..")
            .join("projects")
            .join("app"),
        missing.clone(),
        plain_file,
    ] {
        let (code, message) = error_code(admit(&invalid));
        assert_eq!(
            code,
            app_error::INVALID_PARAMS,
            "{}: {message}",
            invalid.display()
        );
    }
    assert!(!missing.exists(), "admission must never create the root");

    #[cfg(unix)]
    {
        let link = home.join("projects").join("link");
        std::os::unix::fs::symlink(&app, &link).unwrap();
        let (code, message) = error_code(admit(&link));
        assert_eq!(code, app_error::INVALID_PARAMS, "{message}");
        // A symlink inside the projects tree that resolves to a credential
        // store is refused on its resolved form.
        let sneaky = home.join("projects").join("innocent");
        std::os::unix::fs::symlink(home.join(".ssh"), &sneaky).unwrap();
        policy_denied(admit(&sneaky));
    }

    assert_eq!(admit(&app).unwrap(), app);
}

#[tokio::test]
async fn workspace_add_refuses_root_home_and_ssh_end_to_end() {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return;
    };
    let dir = private_tempdir();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    runtime.set_policy_for_test(preset_document(AccessPreset::FullAccess));
    let before = runtime.workspaces.clone();
    let filesystem_root = if cfg!(windows) { "C:\\" } else { "/" };
    for path in [
        PathBuf::from(filesystem_root),
        home.clone(),
        home.join(".ssh"),
    ] {
        for client in [local(), remote()] {
            policy_denied(
                runtime
                    .dispatch(
                        ops_methods::WORKSPACE_ADD,
                        Some(json!({ "path": path, "id": "ws_escape" })),
                        &client,
                    )
                    .await,
            );
        }
    }
    // Relocating an existing workspace onto a protected tree is refused too.
    let repo = mkdir(&dir.path().join("repo"));
    runtime
        .dispatch(
            ops_methods::WORKSPACE_ADD,
            Some(json!({ "path": repo, "id": "ws_repo" })),
            &local(),
        )
        .await
        .unwrap();
    policy_denied(
        runtime
            .dispatch(
                ops_methods::WORKSPACE_UPDATE,
                Some(json!({ "id": "ws_repo", "path": home.join(".ssh") })),
                &local(),
            )
            .await,
    );
    assert!(runtime
        .workspaces
        .iter()
        .all(|w| w.id != "ws_escape" && w.root != home));
    assert_eq!(runtime.workspaces.len(), before.len() + 1);
}

#[tokio::test]
async fn remote_principals_cannot_mutate_the_registry_without_an_allow() {
    let dir = private_tempdir();
    let paths = OwnMeshPaths::for_base(dir.path());
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    runtime.set_policy_for_test(preset_document(AccessPreset::Recommended));
    let remote_root = mkdir(&dir.path().join("remote"));
    let message = policy_denied(
        runtime
            .dispatch(
                ops_methods::WORKSPACE_ADD,
                Some(json!({ "path": remote_root, "id": "ws_remote" })),
                &remote(),
            )
            .await,
    );
    assert!(message.contains("local confirmation"), "{message}");
    // The device owner's local IPC client is the confirmation.
    let local_root = mkdir(&dir.path().join("local"));
    runtime
        .dispatch(
            ops_methods::WORKSPACE_ADD,
            Some(json!({ "path": local_root, "id": "ws_local" })),
            &local(),
        )
        .await
        .unwrap();
    policy_denied(
        runtime
            .dispatch(
                ops_methods::WORKSPACE_REMOVE,
                Some(json!({ "id": "ws_local" })),
                &remote(),
            )
            .await,
    );
    // Full Access allows the write outright, so the remote add succeeds.
    runtime.set_policy_for_test(preset_document(AccessPreset::FullAccess));
    runtime
        .dispatch(
            ops_methods::WORKSPACE_ADD,
            Some(json!({ "path": remote_root, "id": "ws_remote" })),
            &remote(),
        )
        .await
        .unwrap();
}

fn bind_remote_transfer(runtime: &mut DaemonRuntime) {
    runtime.active_remote_operation_id = Some("op_transfer_policy".into());
    runtime.active_remote_payload_hash = Some("a".repeat(64));
    runtime.active_remote_device_id = Some("dev_transfer_policy".into());
    runtime.active_remote_expires_at_unix = Some(DaemonRuntime::now() + 300);
}

/// Runtime with `source.bin`, `.env`, and `id_rsa` in the default workspace and
/// an empty registered `ws_destination`.
fn transfer_runtime(dir: &Path) -> (DaemonRuntime, PathBuf) {
    let paths = OwnMeshPaths::for_base(dir);
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    let destination = mkdir(&dir.join("destination"));
    runtime
        .upsert_workspace(WorkspaceEntry {
            id: "ws_destination".into(),
            root: destination.clone(),
            label: None,
            generation: String::new(),
        })
        .unwrap();
    let source = paths.state_dir.join("workspace");
    for name in ["source.bin", ".env", "id_rsa"] {
        std::fs::write(source.join(name), b"bytes").unwrap();
    }
    bind_remote_transfer(&mut runtime);
    (runtime, destination)
}

async fn plan(runtime: &mut DaemonRuntime, source: &str, destination: &str) -> IpcResult<String> {
    runtime
        .handle_transfer_plan(
            Some(json!({
                "source_path": source,
                "destination_path": destination,
                "destination_workspace_id": "ws_destination",
                "workspace_id": "ws_default"
            })),
            &remote(),
        )
        .await
        .map(|plan| plan["plan_id"].as_str().unwrap().to_owned())
}

async fn prepare(runtime: &mut DaemonRuntime, plan_id: &str) -> IpcResult<Value> {
    runtime
        .handle_transfer_destination_prepare(
            Some(json!({
                "plan_id": plan_id,
                "epoch": 1,
                "fence": 1,
                "next_sequence": 0,
                "next_offset": 0,
                "workspace_id": "ws_destination"
            })),
            &remote(),
        )
        .await
}

#[tokio::test]
async fn read_only_destination_refuses_transfer_writes() {
    let dir = private_tempdir();
    let (mut runtime, destination) = transfer_runtime(dir.path());
    let plan_id = plan(&mut runtime, "source.bin", "received.bin")
        .await
        .unwrap();

    runtime.set_policy_for_test(read_only_policy());
    let message = policy_denied(prepare(&mut runtime, &plan_id).await);
    assert!(message.contains("default deny"), "{message}");
    assert!(std::fs::read_dir(&destination).unwrap().next().is_none());

    // A write-allowing policy admits the same ticket-bound plan.
    runtime.set_policy_for_test(preset_document(AccessPreset::Recommended));
    prepare(&mut runtime, &plan_id).await.unwrap();
}

#[tokio::test]
async fn transfer_destination_refuses_execution_traps_and_credentials_under_every_preset() {
    let dir = private_tempdir();
    let (mut runtime, destination) = transfer_runtime(dir.path());
    for preset in [AccessPreset::Recommended, AccessPreset::FullAccess] {
        runtime.set_policy_for_test(preset_document(preset));
        for (target, reason) in [
            (".git/hooks/pre-commit", "execution-trap"),
            (".git/config", "execution-trap"),
            ("sub/.git", "execution-trap"),
            ("Makefile", "execution-trap"),
            (".envrc", "execution-trap"),
            (".env", "credential-like"),
            ("keys/id_ed25519", "credential-like"),
        ] {
            // Planning reads only the (ordinary) source; the destination end
            // enforces its own policy when it would stage bytes.
            let plan_id = plan(&mut runtime, "source.bin", target).await.unwrap();
            let message = policy_denied(prepare(&mut runtime, &plan_id).await);
            assert!(message.contains(reason), "{preset:?} {target}: {message}");
            assert!(!destination.join(target).exists(), "{target}");
        }
    }
}

#[tokio::test]
async fn transfer_destination_preflight_refuses_execution_traps() {
    let dir = private_tempdir();
    let (mut runtime, destination) = transfer_runtime(dir.path());
    runtime.active_remote_device_id = Some("dev_destination".into());
    runtime.set_policy_for_test(preset_document(AccessPreset::FullAccess));
    let request = |path: &str| {
        json!({
            "transfer_id": "xfer_trap",
            "source_path": "source.bin",
            "destination_path": path,
            "source_principal_id": "principal_a",
            "destination_principal_id": "principal_a",
            "source_device_id": "dev_source",
            "destination_device_id": "dev_destination",
            "source_workspace_id": "ws_default",
            "destination_workspace_id": "ws_destination",
            "workspace_id": "ws_destination",
            "plan_sha256": "a".repeat(64),
            "epoch": 1,
            "fence": 1,
            "session_nonce": "nonce_trap",
            "expires_at": (DaemonRuntime::now() as u64 + 120) * 1000,
            "coordinator_request_id": "coord_trap",
            "workspace_version": 1,
        })
    };
    for target in ["Makefile", ".git/hooks/pre-commit"] {
        let message = policy_denied(
            runtime
                .handle_transfer_preflight_destination(Some(request(target)), &remote())
                .await,
        );
        assert!(message.contains("execution-trap"), "{target}: {message}");
    }
    let ordinary = runtime
        .handle_transfer_preflight_destination(Some(request("received.bin")), &remote())
        .await
        .unwrap();
    assert_eq!(ordinary["available"], json!(true));
    assert!(std::fs::read_dir(&destination).unwrap().next().is_none());
}

#[tokio::test]
async fn transfer_source_refuses_credential_like_files_under_every_preset() {
    let dir = private_tempdir();
    let (mut runtime, _) = transfer_runtime(dir.path());
    for preset in [AccessPreset::Recommended, AccessPreset::FullAccess] {
        runtime.set_policy_for_test(preset_document(preset));
        for source in [".env", "id_rsa"] {
            let message = policy_denied(plan(&mut runtime, source, "copy.bin").await);
            assert!(message.contains("credential-like"), "{source}: {message}");
        }
        plan(&mut runtime, "source.bin", "copy.bin").await.unwrap();
    }
}
