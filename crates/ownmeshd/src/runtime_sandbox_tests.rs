//! End-to-end Developer preset admission: vetted commands auto-run only
//! inside the enforced workspace sandbox; everything else asks.

use super::*;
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

fn developer_runtime(dir: &Path) -> (DaemonRuntime, PathBuf) {
    let paths = OwnMeshPaths::for_base(dir);
    let mut runtime = DaemonRuntime::open(&paths).unwrap();
    runtime.set_policy_for_test(preset_document(AccessPreset::Developer));
    (runtime, paths.state_dir.join("workspace"))
}

async fn exec(runtime: &mut DaemonRuntime, program: &str, args: &[&str]) -> Value {
    exec_with_env(runtime, program, args, &json!({})).await
}

async fn exec_with_env(
    runtime: &mut DaemonRuntime,
    program: &str,
    args: &[&str],
    env: &Value,
) -> Value {
    runtime
        .dispatch(
            methods::OPS_EXEC,
            Some(json!({
                "program": program,
                "args": args,
                "env": env,
                "workspace_id": "ws_default",
                "idempotency_key": format!("dev-{program}-{}-{env}", args.join("-")),
            })),
            &ClientIdentity::new("client:local:test", "test"),
        )
        .await
        .unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn developer_auto_runs_vetted_commands_confined_to_the_workspace() {
    let dir = private_tempdir();
    let (mut runtime, workspace) = developer_runtime(dir.path());
    std::fs::write(workspace.join("visible.txt"), b"in workspace").unwrap();
    let secret = dir.path().join("secret.txt");
    std::fs::write(&secret, b"outside").unwrap();

    let listed = exec(&mut runtime, "ls", &["-1"]).await;
    if !ownmesh_exec::sandbox::probe_host_sandbox().can_enforce() {
        assert_eq!(listed["approval_required"], true, "{listed}");
        return;
    }
    assert_eq!(listed["approval_required"], false, "{listed}");
    let result = &listed["result"];
    assert!(
        result["stdout"].as_str().unwrap().contains("visible.txt"),
        "{listed}"
    );
    assert_eq!(result["sandbox"]["workspace_root"], json!(workspace));
    assert_eq!(result["sandbox"]["workspace_writable"], false);
    assert_eq!(result["sandbox"]["network"]["mode"], "none");

    // Any caller env overlay drops the sandbox lift back to Ask.
    let overlaid = exec_with_env(&mut runtime, "ls", &["-1"], &json!({"LC_ALL": "C"})).await;
    assert_eq!(overlaid["approval_required"], true, "{overlaid}");

    // Content readers and recursive/bulk dumpers never auto-run.
    for (program, args) in [
        ("cat", &["visible.txt"][..]),
        ("grep", &["-r", "TOKEN", "."]),
        ("diff", &["a", "b"]),
    ] {
        let dumped = exec(&mut runtime, program, args).await;
        assert_eq!(dumped["approval_required"], true, "{program}: {dumped}");
    }

    std::fs::write(workspace.join(".env"), b"TOKEN=x").unwrap();
    let credential = exec(&mut runtime, "wc", &["-l", ".env"]).await;
    assert_eq!(credential["approval_required"], true, "{credential}");

    let escaped = exec(&mut runtime, "wc", &["-l", secret.to_str().unwrap()]).await;
    assert_eq!(escaped["approval_required"], false, "{escaped}");
    assert_ne!(escaped["result"]["exit_code"], 0, "{escaped}");
    assert!(
        escaped["result"]["stderr"]
            .as_str()
            .unwrap()
            .contains("Permission denied"),
        "{escaped}"
    );
}

#[tokio::test]
async fn developer_asks_for_unvetted_commands() {
    let dir = private_tempdir();
    let (mut runtime, _) = developer_runtime(dir.path());
    let program = if cfg!(windows) { "cmd.exe" } else { "sh" };
    let pending = exec(&mut runtime, program, &["-c", "echo hi"]).await;
    assert_eq!(pending["approval_required"], true, "{pending}");
}
