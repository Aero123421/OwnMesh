//! Per-command OS sandbox enforcement.
//!
//! Linux: a live child (this test binary re-executed as a probe) runs under
//! Landlock + seccomp and reports what it could do. Other platforms: the
//! public SBPL generator and Windows tier descriptor are checked everywhere.

use ownmesh_exec::sandbox::macos_seatbelt::{seatbelt_profile, SeatbeltContext};
use ownmesh_exec::sandbox::windows_tier::{windows_capabilities, WindowsTier};
use ownmesh_exec::sandbox::{EnforcementTier, NetworkPolicy, SandboxProfile};
use std::path::PathBuf;

/// Newline-separated plan for the probe child: workspace, then secret path.
const PROBE_PLAN_ENV: &str = "SANDBOX_PROBE_PLAN";

/// Probe body. A no-op unless re-executed by a live test with a plan.
#[test]
fn sandbox_probe_child() {
    let Ok(plan) = std::env::var(PROBE_PLAN_ENV) else {
        return;
    };
    let mut lines = plan.lines();
    let workspace = PathBuf::from(lines.next().expect("workspace path"));
    let secret = PathBuf::from(lines.next().expect("secret path"));
    let report = |name: &str, result: std::io::Result<()>| {
        let outcome = match result {
            Ok(()) => "ok".to_owned(),
            Err(error) => error
                .raw_os_error()
                .map_or_else(|| format!("{:?}", error.kind()), |code| code.to_string()),
        };
        println!("probe:{name}={outcome}");
    };
    report(
        "ws_write",
        std::fs::write(workspace.join("out.txt"), b"written"),
    );
    report("ws_read", std::fs::read(workspace.join("in.txt")).map(drop));
    let tmp = PathBuf::from(std::env::var_os("TMPDIR").unwrap_or_default());
    println!("probe:tmpdir={}", tmp.display());
    report("tmp_write", std::fs::write(tmp.join("scratch"), b"tmp"));
    report("secret_read", std::fs::read(&secret).map(drop));
    report(
        "udp_socket",
        std::net::UdpSocket::bind("127.0.0.1:0").map(drop),
    );
    report(
        "tcp_socket",
        std::net::TcpListener::bind("127.0.0.1:0").map(drop),
    );
    report(
        "thread_spawn",
        std::thread::spawn(|| ())
            .join()
            .map_err(|_| std::io::Error::other("thread panicked")),
    );
    report(
        "process_spawn",
        std::process::Command::new("/bin/true")
            .status()
            .and_then(|status| {
                if status.success() {
                    Ok(())
                } else {
                    Err(std::io::Error::other(status.to_string()))
                }
            }),
    );
    #[cfg(target_os = "linux")]
    report("clone_newuser", clone_into_new_user_namespace());
    println!(
        "probe:git_config_count={}",
        std::env::var("GIT_CONFIG_COUNT").unwrap_or_default()
    );
}

/// Raw `clone(CLONE_NEWUSER | SIGCHLD)`: the namespace escape the seccomp
/// filter must refuse even though ordinary forks and threads still work.
#[cfg(target_os = "linux")]
fn clone_into_new_user_namespace() -> std::io::Result<()> {
    use nix::libc;
    let flags = libc::c_ulong::from((libc::CLONE_NEWUSER | libc::SIGCHLD).cast_unsigned());
    // SAFETY: fork-like clone with no new stack; the child only calls the
    // async-signal-safe `_exit`, and the parent reaps it.
    let pid = unsafe { libc::syscall(libc::SYS_clone, flags, 0_usize, 0_usize, 0_usize, 0_usize) };
    match pid {
        -1 => Err(std::io::Error::last_os_error()),
        // SAFETY: in the cloned child; `_exit` never returns.
        0 => unsafe { libc::_exit(0) },
        child => {
            let child = libc::pid_t::try_from(child).map_err(std::io::Error::other)?;
            let mut status = 0;
            // SAFETY: reaps the child created above.
            unsafe { libc::waitpid(child, &raw mut status, 0) };
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
mod live {
    use super::PROBE_PLAN_ENV;
    use ownmesh_exec::sandbox::{probe_host_sandbox, SandboxProfile};
    use ownmesh_exec::{
        pin_executable, prepare_executable, run_command, run_prepared_command_cancellable,
        CommandKind, RunRequest, RunResult,
    };
    use std::collections::{BTreeMap, HashMap};
    use std::path::{Path, PathBuf};

    /// Linux `EACCES`.
    const EACCES: &str = "13";
    /// Linux `EPERM`.
    const EPERM: &str = "1";

    struct Fixture {
        _base: tempfile::TempDir,
        workspace: PathBuf,
        secret: PathBuf,
        helper: PathBuf,
    }

    fn fixture() -> Fixture {
        use std::os::unix::fs::PermissionsExt;
        let base = tempfile::tempdir().expect("tempdir");
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("in.txt"), b"input").unwrap();
        let secret = base.path().join("secret.txt");
        std::fs::write(&secret, b"top secret").unwrap();
        let helper = base.path().join("probe-helper");
        std::fs::copy(std::env::current_exe().unwrap(), &helper).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        Fixture {
            _base: base,
            workspace,
            secret,
            helper,
        }
    }

    fn request(fixture: &Fixture, program: &Path, sandbox: Option<SandboxProfile>) -> RunRequest {
        let plan = format!(
            "{}\n{}",
            fixture.workspace.display(),
            fixture.secret.display()
        );
        RunRequest {
            kind: CommandKind::Structured,
            program: program.to_string_lossy().into_owned(),
            args: [
                "--exact",
                "sandbox_probe_child",
                "--nocapture",
                "--test-threads=1",
            ]
            .map(str::to_owned)
            .to_vec(),
            cwd: Some(fixture.workspace.clone()),
            env: HashMap::from([(PROBE_PLAN_ENV.to_owned(), plan)]),
            stdin: None,
            timeout_ms: Some(60_000),
            max_output_bytes: 64 * 1024,
            idempotency_key: None,
            sandbox,
        }
    }

    fn probes(result: &RunResult) -> BTreeMap<String, String> {
        assert_eq!(
            result.exit_code,
            Some(0),
            "probe child failed: stdout={} stderr={}",
            result.stdout,
            result.stderr
        );
        result
            .stdout
            .lines()
            // libtest prints the first probe on its `test … ...` status line.
            .filter_map(|line| line.split_once("probe:").map(|(_, probe)| probe))
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect()
    }

    fn assert_confined(probes: &BTreeMap<String, String>, workspace_writable: bool) {
        let eacces = EACCES;
        let ws_write = if workspace_writable { "ok" } else { eacces };
        assert_eq!(probes["ws_write"], ws_write, "{probes:?}");
        assert_eq!(probes["ws_read"], "ok", "{probes:?}");
        assert_eq!(probes["tmp_write"], "ok", "{probes:?}");
        assert_eq!(
            probes["secret_read"], eacces,
            "sibling secret must be denied"
        );
        assert_eq!(probes["udp_socket"], eacces, "seccomp must deny AF_INET");
        assert_eq!(probes["tcp_socket"], eacces, "seccomp must deny AF_INET");
        assert_eq!(probes["thread_spawn"], "ok", "threads must still spawn");
        assert_eq!(
            probes["process_spawn"], "ok",
            "fork/posix_spawn must fall back from clone3 to clone"
        );
        assert_eq!(
            probes["clone_newuser"], EPERM,
            "seccomp must refuse clone(CLONE_NEWUSER)"
        );
        assert_eq!(probes["git_config_count"], "11", "git hardening env");
        let tmpdir = Path::new(&probes["tmpdir"]);
        assert!(tmpdir
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("ownmesh-sbx-")));
        assert!(
            !tmpdir.exists(),
            "private TMPDIR must be removed after exit"
        );
    }

    fn profile(fixture: &Fixture, workspace_writable: bool) -> SandboxProfile {
        let mut profile = SandboxProfile::workspace(&fixture.workspace);
        profile.read_exec_paths.push(fixture.helper.clone());
        profile.workspace_writable = workspace_writable;
        profile
    }

    #[tokio::test]
    async fn unsandboxed_control_can_read_the_sibling_secret() {
        let fixture = fixture();
        let result = run_command(&request(&fixture, &fixture.helper, None), None)
            .await
            .unwrap();
        let probes = probes(&result);
        assert_eq!(probes["secret_read"], "ok");
        assert_eq!(probes["udp_socket"], "ok");
    }

    fn require_linux_sandbox() -> bool {
        std::env::var("OWNMESH_REQUIRE_LINUX_SANDBOX").is_ok_and(|value| value == "1")
    }

    fn assert_enforcement_or_fail_closed(
        capabilities: &ownmesh_exec::sandbox::SandboxCapabilities,
        result: &Result<RunResult, ownmesh_exec::ExecError>,
    ) -> bool {
        if capabilities.can_enforce() {
            return true;
        }
        assert!(
            !require_linux_sandbox(),
            "OWNMESH_REQUIRE_LINUX_SANDBOX=1 but host sandbox cannot enforce: {capabilities:?}"
        );
        let error = result
            .as_ref()
            .expect_err("unenforceable sandbox must fail closed");
        assert!(error.to_string().contains("sandbox required"), "{error}");
        false
    }

    #[tokio::test]
    async fn landlock_and_seccomp_confine_an_ordinary_launch() {
        let fixture = fixture();
        let capabilities = probe_host_sandbox();
        let req = request(&fixture, &fixture.helper, Some(profile(&fixture, true)));
        let result = run_command(&req, None).await;
        if !assert_enforcement_or_fail_closed(&capabilities, &result) {
            return;
        }
        assert_confined(&probes(&result.unwrap()), true);
        assert!(fixture.workspace.join("out.txt").is_file());
    }

    #[tokio::test]
    async fn read_only_workspace_denies_writes_but_keeps_private_tmp_writable() {
        let fixture = fixture();
        let capabilities = probe_host_sandbox();
        let req = request(&fixture, &fixture.helper, Some(profile(&fixture, false)));
        let result = run_command(&req, None).await;
        if !assert_enforcement_or_fail_closed(&capabilities, &result) {
            return;
        }
        // ws_write == EACCES, ws_read/tmp_write == ok (asserted inside).
        assert_confined(&probes(&result.unwrap()), false);
        assert!(!fixture.workspace.join("out.txt").exists());
    }

    #[tokio::test]
    async fn landlock_and_seccomp_confine_a_prepared_memfd_launch() {
        let fixture = fixture();
        let capabilities = probe_host_sandbox();
        let pin = pin_executable(&fixture.helper, CommandKind::Structured).unwrap();
        let prepared = prepare_executable(&fixture.helper, &pin, &pin, None).unwrap();
        // The prepared image is a sealed memfd: the on-disk helper path is not
        // granted, proving execution does not depend on a path rule. The
        // default profile leaves the workspace read-only.
        let req = request(
            &fixture,
            &fixture.helper,
            Some(SandboxProfile::workspace(&fixture.workspace)),
        );
        let result = run_prepared_command_cancellable(&req, prepared, None, None).await;
        if !assert_enforcement_or_fail_closed(&capabilities, &result) {
            return;
        }
        assert_confined(&probes(&result.unwrap()), false);
    }

    #[tokio::test]
    async fn invalid_profiles_are_refused_before_spawn() {
        let fixture = fixture();
        let marker = fixture.workspace.join("out.txt");
        let req = request(
            &fixture,
            &fixture.helper,
            Some(SandboxProfile::workspace("relative/ws")),
        );
        assert!(run_command(&req, None).await.is_err());
        assert!(!marker.exists(), "refused launch must not run the child");
    }

    #[test]
    fn host_probe_reports_landlock_honestly() {
        let capabilities = probe_host_sandbox();
        assert_eq!(capabilities.platform, "linux");
        assert_eq!(capabilities.mechanism, "landlock+seccomp");
        if capabilities.can_enforce() {
            assert!(capabilities.landlock_abi.is_some_and(|abi| abi >= 1));
            assert!(capabilities.seccomp_filter);
        } else {
            assert!(!capabilities.gaps.is_empty());
        }
    }
}

#[test]
fn seatbelt_profile_denylist_trails_and_protects_custody() {
    let mut profile = SandboxProfile::workspace("/Users/dev/proj");
    profile.network = NetworkPolicy::LoopbackProxy { port: 8888 };
    let context = SeatbeltContext {
        home: PathBuf::from("/Users/dev"),
        private_tmp: PathBuf::from("/var/folders/t/ownmesh-sbx"),
    };
    let policy = seatbelt_profile(&profile, &context).unwrap();
    let last_allow = policy.rfind("(allow").unwrap();
    for protected in [
        "/Users/dev/Library/Application Support/OwnMesh",
        "/private/var/run/ownmesh",
        "/Users/dev/.ssh",
    ] {
        let at = policy.find(protected).expect("protected path present");
        assert!(at > last_allow, "{protected} deny must trail every allow");
    }
    assert!(policy.contains("(deny file-write-unlink (literal \"/Users/dev/proj/.git\"))"));
    assert!(policy.contains("/private/var/folders/t/ownmesh-sbx"));
    assert!(policy.contains("localhost:8888"));
    assert!(!policy.contains("(allow network*)"));
}

#[test]
fn windows_tiers_fail_closed_below_kernel_confinement() {
    assert!(!windows_capabilities(None).can_enforce());
    assert_eq!(
        windows_capabilities(Some(WindowsTier::JobObjectBaseline)).tier,
        EnforcementTier::BaselineOnly
    );
    let enforceable: Vec<u8> = WindowsTier::ALL
        .into_iter()
        .filter(|tier| windows_capabilities(Some(*tier)).can_enforce())
        .map(WindowsTier::level)
        .collect();
    assert_eq!(enforceable, [2, 3]);
    assert_eq!(
        windows_capabilities(Some(WindowsTier::BrokerWfpWriteRestricted)).tier,
        EnforcementTier::Full
    );
}
