//! Unit tests for the macOS LaunchAgent (`launchctl`) state machine.

use super::super::security::{canonicalize_executable, validate_service_path};
use super::*;
use ownmesh_config::OwnMeshPaths;
use std::collections::VecDeque;
use std::sync::Mutex;
use tempfile::TempDir;

type LaunchctlResponder =
    Box<dyn Fn(&[&str], usize) -> Result<CommandOutput, String> + Send + Sync>;

struct ScriptedLaunchctl {
    calls: Mutex<Vec<Vec<String>>>,
    responder: LaunchctlResponder,
}

impl ScriptedLaunchctl {
    fn new(
        responder: impl Fn(&[&str], usize) -> Result<CommandOutput, String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            responder: Box::new(responder),
        }
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

impl ProcessRunner for ScriptedLaunchctl {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        assert_eq!(program, "launchctl");
        let call_index = {
            let mut guard = self.calls.lock().unwrap();
            guard.push(args.iter().map(|s| (*s).to_string()).collect());
            guard.len() - 1
        };
        (self.responder)(args, call_index)
    }
}

fn ok(stdout: &str) -> Result<CommandOutput, String> {
    Ok(CommandOutput {
        status: 0,
        stdout: stdout.into(),
        stderr: String::new(),
    })
}

fn err_out(status: i32, stderr: &str) -> Result<CommandOutput, String> {
    Ok(CommandOutput {
        status,
        stdout: String::new(),
        stderr: stderr.into(),
    })
}

fn sample_service_paths(dir: &TempDir) -> ServicePaths {
    let om = OwnMeshPaths::for_base(dir.path());
    om.ensure_layout().unwrap();
    let exe_path = dir.path().join("ownmeshd");
    fs::write(&exe_path, b"#!/bin/sh\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    ServicePaths {
        executable: canonicalize_executable(&exe_path).unwrap(),
        config_dir: validate_service_path(&om.config_dir, "config_dir", true).unwrap(),
        state_dir: validate_service_path(&om.state_dir, "state_dir", true).unwrap(),
        runtime_dir: validate_service_path(&om.runtime_dir, "runtime_dir", true).unwrap(),
    }
}

#[test]
fn start_skips_bootstrap_when_job_is_already_loaded() {
    let dir = TempDir::new().unwrap();
    let plist = dir.path().join(format!("{SERVICE_LABEL}.plist"));
    fs::write(&plist, b"<plist/>").unwrap();

    let runner = ScriptedLaunchctl::new(|args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["enable", "gui/501/dev.ownmesh.ownmeshd"]
        | ["kickstart", "-k", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => ok("state = running\npid = 42\n"),
        ["bootstrap", ..] => err_out(5, "Bootstrap failed: 5: Input/output error\n"),
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    start_macos_in(&runner, &plist, "501", Duration::ZERO).unwrap();

    let calls = runner.calls();
    assert!(
        !calls
            .iter()
            .any(|c| c.first().map(String::as_str) == Some("bootstrap")),
        "start must not call bootstrap when launchctl print confirms the job is already loaded: {calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| c == &["kickstart", "-k", "gui/501/dev.ownmesh.ownmeshd"]),
        "start must still kickstart the loaded job: {calls:?}"
    );
}

#[test]
fn start_recovers_when_bootstrap_races_with_already_loaded_io_error() {
    let dir = TempDir::new().unwrap();
    let plist = dir.path().join(format!("{SERVICE_LABEL}.plist"));
    fs::write(&plist, b"<plist/>").unwrap();

    // First job print reports absent; bootstrap races and returns modern macOS
    // `5: Input/output error`, then the post-bootstrap print confirms loaded.
    let print_replies = Mutex::new(VecDeque::from([
        err_out(
            113,
            "Could not find service \"dev.ownmesh.ownmeshd\" in domain for user gui: 501\n",
        ),
        ok("state = running\n"),
    ]));

    let runner = ScriptedLaunchctl::new(move |args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["enable", "gui/501/dev.ownmesh.ownmeshd"]
        | ["kickstart", "-k", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => {
            print_replies.lock().unwrap().pop_front().unwrap()
        }
        ["bootstrap", "gui/501", _] => err_out(5, "Bootstrap failed: 5: Input/output error\n"),
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    start_macos_in(&runner, &plist, "501", Duration::ZERO).unwrap();
}

#[test]
fn install_waits_for_async_bootout_and_retries_transient_bootstrap() {
    let dir = TempDir::new().unwrap();
    let paths = sample_service_paths(&dir);
    let plist = dir
        .path()
        .join("LaunchAgents")
        .join(format!("{SERVICE_LABEL}.plist"));

    // Initial check: loaded. After bootout: 1 still-loaded poll, then absent.
    // First bootstrap: transient `5: Input/output error` -> retried without
    // treating an already-loaded check as success. Second bootstrap: success.
    let print_replies = Mutex::new(VecDeque::from([
        ok("state = running\n"),
        ok("state = running\n"),
        err_out(113, "Could not find specified service\n"),
    ]));
    let bootstrap_replies = Mutex::new(VecDeque::from([
        err_out(5, "Bootstrap failed: 5: Input/output error\n"),
        ok(""),
    ]));

    let runner = ScriptedLaunchctl::new(move |args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => {
            print_replies.lock().unwrap().pop_front().unwrap()
        }
        ["bootout", "gui/501/dev.ownmesh.ownmeshd"]
        | ["enable", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["bootstrap", "gui/501", _] => bootstrap_replies.lock().unwrap().pop_front().unwrap(),
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    install_macos_in(
        &runner,
        &paths,
        &plist,
        "501",
        Duration::ZERO,
        Duration::ZERO,
    )
    .unwrap();
    assert!(plist.is_file());

    let calls = runner.calls();
    let enable_pos = calls
        .iter()
        .position(|c| c == &["enable", "gui/501/dev.ownmesh.ownmeshd"])
        .expect("enable called");
    let bootstrap_pos = calls
        .iter()
        .position(|c| c.first().map(String::as_str) == Some("bootstrap"))
        .expect("bootstrap called");
    assert!(
        enable_pos < bootstrap_pos,
        "enable must run before bootstrap to clear persisted disabled overrides"
    );
}

#[test]
fn stop_waits_for_async_bootout_and_keeps_plist() {
    let dir = TempDir::new().unwrap();
    let plist = dir.path().join(format!("{SERVICE_LABEL}.plist"));
    fs::write(&plist, b"<plist/>").unwrap();

    let print_replies = Mutex::new(VecDeque::from([
        ok("state = running\n"),
        err_out(113, "Could not find specified service\n"),
    ]));

    let runner = ScriptedLaunchctl::new(move |args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["bootout", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => {
            print_replies.lock().unwrap().pop_front().unwrap()
        }
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    stop_macos_in(&runner, &plist, "501", Duration::ZERO).unwrap();
    assert!(
        plist.is_file(),
        "stop must keep the LaunchAgent plist on disk"
    );
    let print_polls = runner
        .calls()
        .iter()
        .filter(|c| c.as_slice() == ["print", "gui/501/dev.ownmesh.ownmeshd"])
        .count();
    assert_eq!(
        print_polls, 2,
        "stop must poll launchctl print until async bootout reports unloaded"
    );
}

#[test]
fn headless_macos_falls_back_from_gui_to_user_domain() {
    let dir = TempDir::new().unwrap();
    let plist = dir.path().join(format!("{SERVICE_LABEL}.plist"));
    fs::write(&plist, b"<plist/>").unwrap();

    let runner = ScriptedLaunchctl::new(|args, _| match args {
        ["print", "gui/501"] => err_out(113, "Could not find domain for\n"),
        ["print", "user/501"] => ok("user/501 = {\n"),
        ["enable", "user/501/dev.ownmesh.ownmeshd"]
        | ["kickstart", "-k", "user/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["print", "user/501/dev.ownmesh.ownmeshd"] => ok("state = running\n"),
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    assert_eq!(resolve_launchd_domain(&runner, "501"), "user/501");
    start_macos_in(&runner, &plist, "501", Duration::ZERO).unwrap();

    let snap = probe_macos_in(&runner, &plist, "501");
    assert!(snap.installed);
    assert_eq!(snap.running, Some(true));
}

#[test]
fn uninstall_keeps_plist_when_job_remains_loaded_after_bootout() {
    let dir = TempDir::new().unwrap();
    let plist = dir.path().join(format!("{SERVICE_LABEL}.plist"));
    fs::write(&plist, b"<plist/>").unwrap();

    let runner = ScriptedLaunchctl::new(|args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["bootout", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => ok("state = running\n"),
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    let err = uninstall_macos_in(&runner, &plist, "501", Duration::ZERO).unwrap_err();
    assert!(err.contains("still loaded"), "unexpected error: {err}");
    assert!(
        plist.is_file(),
        "plist must not be deleted when unload was not confirmed"
    );
}

#[test]
fn install_fails_closed_without_overwriting_plist_when_prior_job_remains_loaded() {
    let dir = TempDir::new().unwrap();
    let paths = sample_service_paths(&dir);
    let plist = dir
        .path()
        .join("LaunchAgents")
        .join(format!("{SERVICE_LABEL}.plist"));
    fs::create_dir_all(plist.parent().unwrap()).unwrap();
    let original = "<plist><dict><key>Label</key><string>prior</string></dict></plist>\n";
    fs::write(&plist, original).unwrap();

    let runner = ScriptedLaunchctl::new(|args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["bootout", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => ok("state = running\n"),
        other => panic!("unexpected launchctl call after failed unload: {other:?}"),
    });

    let err = install_macos_in(
        &runner,
        &paths,
        &plist,
        "501",
        Duration::ZERO,
        Duration::ZERO,
    )
    .unwrap_err();
    assert!(err.contains("still loaded"), "unexpected error: {err}");
    assert_eq!(
        fs::read_to_string(&plist).unwrap(),
        original,
        "install must not overwrite existing plist when prior job stayed loaded"
    );
}

#[test]
fn install_does_not_accept_already_loaded_error_as_bootstrap_success() {
    let dir = TempDir::new().unwrap();
    let paths = sample_service_paths(&dir);
    let plist = dir
        .path()
        .join("LaunchAgents")
        .join(format!("{SERVICE_LABEL}.plist"));

    let runner = ScriptedLaunchctl::new(|args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => {
            err_out(113, "Could not find specified service\n")
        }
        ["enable", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["bootstrap", "gui/501", _] => {
            err_out(37, "Bootstrap failed: 37: Service already loaded\n")
        }
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    let err = install_macos_in(
        &runner,
        &paths,
        &plist,
        "501",
        Duration::ZERO,
        Duration::ZERO,
    )
    .unwrap_err();
    assert!(
        err.contains("launchctl bootstrap failed"),
        "install must fail closed when bootstrap fails: {err}"
    );
}

#[test]
fn stop_fails_closed_when_job_remains_loaded_after_bootout() {
    let dir = TempDir::new().unwrap();
    let plist = dir.path().join(format!("{SERVICE_LABEL}.plist"));
    fs::write(&plist, b"<plist/>").unwrap();

    let runner = ScriptedLaunchctl::new(|args, _| match args {
        ["print", "gui/501"] => ok("gui/501 = {\n"),
        ["bootout", "gui/501/dev.ownmesh.ownmeshd"] => ok(""),
        ["print", "gui/501/dev.ownmesh.ownmeshd"] => ok("state = running\n"),
        other => panic!("unexpected launchctl call: {other:?}"),
    });

    let err = stop_macos_in(&runner, &plist, "501", Duration::ZERO).unwrap_err();
    assert!(err.contains("still loaded"), "unexpected error: {err}");
    assert!(plist.is_file(), "stop must keep the LaunchAgent plist");
}
