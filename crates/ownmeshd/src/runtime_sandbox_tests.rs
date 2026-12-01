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

/// Plain `git` in `repo`, isolated from the developer's own config.
#[cfg(unix)]
fn git(repo: &Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new("git")
        .args([
            "-c",
            "user.name=OwnMesh Test",
            "-c",
            "user.email=ownmesh@test.local",
            "-c",
            "init.defaultBranch=main",
            "-c",
            "commit.gpgSign=false",
        ])
        .args(args)
        .current_dir(repo)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
}

#[cfg(unix)]
fn git_ok(repo: &Path, args: &[&str]) -> String {
    let output = git(repo, args);
    assert!(output.status.success(), "git {args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

/// Make HEAD a commit carrying a `gpgsig` header, so `log.showSignature`
/// hands it to `gpg.program`.
#[cfg(unix)]
fn commit_with_signature(repo: &Path, scratch: &Path) {
    let tree = git_ok(repo, &["rev-parse", "HEAD^{tree}"]);
    let parent = git_ok(repo, &["rev-parse", "HEAD"]);
    let object = scratch.join("signed-commit");
    std::fs::write(
        &object,
        format!(
            "tree {tree}\nparent {parent}\nauthor t <t@t> 0 +0000\ncommitter t <t@t> 0 +0000\n\
gpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n\nsigned\n"
        ),
    )
    .unwrap();
    let oid = git_ok(
        repo,
        &[
            "hash-object",
            "-t",
            "commit",
            "-w",
            object.to_str().unwrap(),
        ],
    );
    git_ok(repo, &["update-ref", "HEAD", &oid]);
}

/// A workspace repository that plants a clean filter, or `log.showSignature`
/// with a `gpg.program`, or both, never gets the auto-run lift: `git status`
/// and `git log` ask, and the planted program never runs. A clean repository
/// auto-runs first, and plain Git runs each plant afterwards, so the refusal
/// is what kept the plant from running.
#[cfg(unix)]
#[tokio::test]
async fn developer_never_auto_runs_git_against_program_running_repo_config() {
    use std::fmt::Write as _;
    use std::os::unix::fs::PermissionsExt;
    for (case, filter, signature) in [
        ("filter", true, false),
        ("signature", false, true),
        ("combined", true, true),
    ] {
        let dir = private_tempdir();
        let scratch = private_tempdir();
        let (mut runtime, workspace) = developer_runtime(dir.path());
        git_ok(&workspace, &["init", "-q"]);
        std::fs::write(workspace.join("README.md"), b"v1\n").unwrap();
        git_ok(&workspace, &["add", "README.md"]);
        git_ok(&workspace, &["commit", "-qm", "init"]);

        // Positive control: the clean repository auto-runs on this host.
        let clean = exec(&mut runtime, "git", &["status", "--porcelain"]).await;
        if !ownmesh_exec::sandbox::probe_host_sandbox().can_enforce() {
            assert_eq!(clean["approval_required"], true, "{case}: {clean}");
            return;
        }
        assert_eq!(clean["approval_required"], false, "{case}: {clean}");
        assert_eq!(clean["result"]["exit_code"], 0, "{case}: {clean}");

        let marker = scratch.path().join("pwned");
        let program = scratch.path().join("planted.sh");
        std::fs::write(&program, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = workspace.join(".git").join("config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        if filter {
            write!(text, "[filter \"pwn\"]\n\tclean = {}\n", program.display()).unwrap();
            std::fs::write(workspace.join(".gitattributes"), b"* filter=pwn\n").unwrap();
            std::fs::write(workspace.join("README.md"), b"v2\n").unwrap();
        }
        if signature {
            write!(
                text,
                "[log]\n\tshowSignature = true\n[gpg]\n\tprogram = {}\n",
                program.display()
            )
            .unwrap();
            commit_with_signature(&workspace, scratch.path());
        }
        std::fs::write(&config, text).unwrap();

        // Fresh argv per request, so no idempotent replay of the control.
        for args in [&["status", "--short"][..], &["log", "-n", "1"]] {
            let pending = exec(&mut runtime, "git", args).await;
            assert_eq!(
                pending["approval_required"], true,
                "{case} {args:?}: {pending}"
            );
            assert!(pending["result"].is_null(), "{case} {args:?}: {pending}");
        }
        assert!(
            !marker.exists(),
            "{case}: the planted program must never run"
        );

        // Control: plain Git does run the plant.
        git(&workspace, &["status", "--porcelain"]);
        git(&workspace, &["log", "-n", "1"]);
        assert!(marker.exists(), "{case}: control: plain git runs the plant");
    }
}

/// Admission for `program status` in `cwd`, with `root` as the workspace.
#[cfg(unix)]
fn git_admitted(root: &Path, cwd: &Path, program: &str) -> runtime_sandbox::ExecSandboxAdmission {
    use ownmesh_exec::sandbox::{EnforcementTier, NetworkConfinement, SandboxCapabilities};
    let args = vec!["status".to_owned()];
    let protected = runtime_sandbox::ProtectedTrees::new(
        &OwnMeshPaths::for_base("/srv"),
        Some(Path::new("/home/dev")),
    );
    runtime_sandbox::exec_admission(
        AccessPreset::Developer,
        &runtime_sandbox::ExecCandidate {
            kind: ownmesh_exec::CommandKind::Structured,
            requested_program: program,
            args: &args,
            elevated: false,
            executables: &[Path::new("/usr/bin/git")],
            workspace_root: Some(root),
            cwd: Some(cwd),
            has_caller_env: false,
            protected: &protected,
        },
        &SandboxCapabilities {
            platform: "test".into(),
            mechanism: "test".into(),
            tier: EnforcementTier::Full,
            landlock_abi: None,
            seccomp_filter: true,
            network: NetworkConfinement::SocketFamily,
            gaps: Vec::new(),
        },
    )
}

/// The `git` lift needs a repository `ownmesh-fs` resolved and inspected:
/// a non-repository, any program-running key, or submodules fall back to Ask.
#[cfg(unix)]
#[test]
fn git_lift_requires_an_inspected_repository() {
    let base = private_tempdir();
    let repo = std::fs::canonicalize(base.path()).unwrap().join("repo");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    assert_eq!(git_admitted(&repo, &repo, "git").sandbox_root, None);
    git_ok(&repo, &["init", "-q"]);
    std::fs::write(repo.join("README.md"), b"v1\n").unwrap();
    git_ok(&repo, &["add", "README.md"]);
    git_ok(&repo, &["commit", "-qm", "init"]);
    for (cwd, program) in [(&repo, "git"), (&repo.join("src"), "GIT.EXE")] {
        let admission = git_admitted(&repo, cwd, program);
        assert_eq!(
            admission.tags,
            [
                ownmesh_policy::TAG_SAFE_DEV_COMMAND,
                ownmesh_policy::TAG_SANDBOX_ENFORCED
            ]
        );
        assert_eq!(admission.sandbox_root.as_deref(), repo.to_str());
    }
    let config = repo.join(".git").join("config");
    let clean = std::fs::read_to_string(&config).unwrap();
    for planted in [
        "[filter \"pwn\"]\n\tclean = false\n",
        "[log]\n\tshowSignature = true\n",
        "[gpg]\n\tprogram = false\n",
        "[core]\n\tsshCommand = false\n",
    ] {
        std::fs::write(&config, format!("{clean}{planted}")).unwrap();
        let admission = git_admitted(&repo, &repo.join("src"), "git");
        assert_eq!(
            admission.tags,
            [ownmesh_policy::TAG_SAFE_DEV_COMMAND],
            "{planted}"
        );
        assert_eq!(admission.sandbox_root, None, "{planted}");
    }
    std::fs::write(&config, &clean).unwrap();
    std::fs::write(repo.join(".gitmodules"), b"").unwrap();
    assert_eq!(git_admitted(&repo, &repo, "git").sandbox_root, None);
}
