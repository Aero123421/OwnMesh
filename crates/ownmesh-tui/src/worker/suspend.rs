//! Jobs that borrow the real terminal: setup, re-authentication, approval
//! decisions. They run on a blocking thread while the UI is suspended and
//! stop promptly (killing the child) when `cancel` is raised.

use super::{local, setup};
use crate::action::{DecisionOutcome, SuspendOutcome};
use crate::effect::SuspendJob;
use crate::i18n::{t, Lang, Msg};
use crate::sanitize::SafeText;
use crate::state::wizard::Identity;
use crate::state::{Decision, SetupOutcome, SetupRequest};
use ownmesh_config::OwnMeshPaths;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Bound on the browser/passkey approval wait.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(6 * 60 + 30);
/// Bound on `ownmesh service install` / `service start` invoked by setup.
pub const SERVICE_STEP_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);

/// Everything a job needs; owned so it can move to a blocking thread.
#[derive(Debug, Clone)]
pub struct JobContext {
    pub paths: OwnMeshPaths,
    pub cli: Option<PathBuf>,
    pub lang: Lang,
}

/// How one child process ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exit {
    Success,
    Failure,
    TimedOut,
    Cancelled,
}

/// `ownmesh approval <verb> -- <id>`: `--` keeps an id that starts with `-`
/// from ever becoming an option; the CLI generates the idempotency key.
#[must_use]
pub fn approval_args(decision: Decision, exact_id: &str) -> Vec<OsString> {
    vec![
        OsString::from("approval"),
        OsString::from(decision.cli_verb()),
        OsString::from("--"),
        OsString::from(exact_id),
    ]
}

/// Headless-safe device-code login.
#[must_use]
pub fn reauth_args() -> Vec<OsString> {
    vec![OsString::from("login"), OsString::from("--device")]
}

fn run_step(
    cli: &Path,
    args: &[OsString],
    stdin: Stdio,
    timeout: Option<Duration>,
    cancel: &AtomicBool,
) -> Exit {
    let Ok(mut child) = Command::new(cli)
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
    else {
        return Exit::Failure;
    };
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Exit::Success
                } else {
                    Exit::Failure
                }
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Exit::Failure;
            }
        }
        let expired = timeout.is_some_and(|limit| started.elapsed() >= limit);
        if expired || cancel.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return if expired {
                Exit::TimedOut
            } else {
                Exit::Cancelled
            };
        }
        std::thread::sleep(POLL);
    }
}

const MAX_CAPTURED_STDERR: usize = 4_096;

fn run_step_with_stderr(
    cli: &Path,
    args: &[OsString],
    stdin: Stdio,
    timeout: Option<Duration>,
    cancel: &AtomicBool,
) -> (Exit, String) {
    let Ok(mut child) = Command::new(cli)
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return (Exit::Failure, "failed to spawn ownmesh CLI".to_string());
    };
    let reader = child.stderr.take().map(|mut stderr| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0_u8; 1_024];
            while let Ok(n) = stderr.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                let _ = std::io::Write::write_all(&mut std::io::stderr(), &chunk[..n]);
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_CAPTURED_STDERR {
                    let excess = buf.len() - MAX_CAPTURED_STDERR;
                    buf.drain(..excess);
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    });
    let started = Instant::now();
    let exit = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                break if status.success() {
                    Exit::Success
                } else {
                    Exit::Failure
                }
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break Exit::Failure;
            }
        }
        let expired = timeout.is_some_and(|limit| started.elapsed() >= limit);
        if expired || cancel.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            break if expired {
                Exit::TimedOut
            } else {
                Exit::Cancelled
            };
        }
        std::thread::sleep(POLL);
    };
    let captured = reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    (exit, summarize_stderr(&captured))
}

fn summarize_stderr(captured: &str) -> String {
    let lines: Vec<&str> = captured
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if let Some(cause) = lines.iter().rev().find(|line| {
        let lower = line.to_ascii_lowercase();
        !lower.starts_with("hint:")
            && (lower.contains("error")
                || lower.contains("failed")
                || lower.contains("service install:")
                || lower.contains("service start:")
                || lower.contains("launchctl")
                || lower.contains("schtasks")
                || lower.contains("systemctl"))
    }) {
        return (*cause).to_string();
    }
    lines
        .iter()
        .rev()
        .find(|line| !line.to_ascii_lowercase().starts_with("hint:"))
        .or_else(|| lines.last())
        .map(|line| (*line).to_string())
        .unwrap_or_default()
}

fn missing_cli(lang: Lang) -> SafeText {
    SafeText::new(t(lang, Msg::BlockCliMissing))
}

fn setup(context: &JobContext, request: &SetupRequest, cancel: &AtomicBool) -> SetupOutcome {
    // Re-check right before acting: custody may have changed since the prompt.
    match local::inspect_custody(&context.paths) {
        Ok(findings) if findings.is_empty() || !request.is_interactive() => {}
        Ok(_) => {
            return SetupOutcome::Failed(SafeText::new(t(context.lang, Msg::CustodyStillBlocked)))
        }
        Err(error) => return SetupOutcome::Failed(error),
    }
    let Some(cli) = context.cli.as_deref().filter(|p| p.is_file()) else {
        return SetupOutcome::Failed(missing_cli(context.lang));
    };
    if let Err(error) = setup::apply_setup_request(&context.paths, request) {
        return SetupOutcome::Failed(error);
    }
    println!("\n{}\n", t(context.lang, Msg::SetupBanner));
    let mut steps: Vec<(&str, Vec<OsString>)> = Vec::new();
    if request.identity == Identity::LoginAndEnroll {
        steps.push(("ownmesh login", reauth_args()));
    }
    if request.identity != Identity::Keep {
        steps.push((
            "ownmesh device enroll",
            vec!["device".into(), "enroll".into()],
        ));
    }
    for (name, args) in steps {
        match run_step(cli, &args, Stdio::inherit(), None, cancel) {
            Exit::Success => {}
            Exit::Cancelled => return SetupOutcome::Cancelled,
            Exit::Failure | Exit::TimedOut => {
                return SetupOutcome::Failed(SafeText::new(&format!("{name} failed")));
            }
        }
    }
    if request.install_agent {
        for verb in ["install", "start"] {
            let args: Vec<OsString> = vec![OsString::from("service"), OsString::from(verb)];
            match run_step_with_stderr(
                cli,
                &args,
                Stdio::inherit(),
                Some(SERVICE_STEP_TIMEOUT),
                cancel,
            ) {
                (Exit::Success, _) => {}
                (Exit::Cancelled, _) => return SetupOutcome::Cancelled,
                (Exit::TimedOut, _) => {
                    return SetupOutcome::AgentUnavailable(SafeText::new(&format!(
                        "ownmesh service {verb} timed out"
                    )));
                }
                (Exit::Failure, detail) => {
                    let msg = if detail.is_empty() {
                        format!("ownmesh service {verb} failed")
                    } else {
                        format!("ownmesh service {verb}: {detail}")
                    };
                    return SetupOutcome::AgentUnavailable(SafeText::new(&msg));
                }
            }
        }
    }
    SetupOutcome::Complete
}

/// Run `job` to completion (blocking).
#[must_use]
pub fn run(context: &JobContext, job: SuspendJob, cancel: &Arc<AtomicBool>) -> SuspendOutcome {
    match job {
        SuspendJob::Setup(request) => SuspendOutcome::Setup(setup(context, &request, cancel)),
        SuspendJob::Reauthenticate => {
            let Some(cli) = context.cli.as_deref().filter(|p| p.is_file()) else {
                eprintln!("{}", missing_cli(context.lang));
                return SuspendOutcome::Reauthenticated(false);
            };
            println!("\n{}\n", t(context.lang, Msg::ReauthBanner));
            let exit = run_step(cli, &reauth_args(), Stdio::inherit(), None, cancel);
            SuspendOutcome::Reauthenticated(exit == Exit::Success)
        }
        SuspendJob::Decide { decision, exact_id } => {
            let Some(cli) = context.cli.as_deref().filter(|p| p.is_file()) else {
                return SuspendOutcome::Decision(DecisionOutcome::Failed);
            };
            println!("\n{}\n", t(context.lang, Msg::ApprovalsBrowserFlow));
            let args = approval_args(decision, &exact_id);
            let outcome = match run_step(cli, &args, Stdio::null(), Some(APPROVAL_TIMEOUT), cancel)
            {
                Exit::Success => DecisionOutcome::Applied,
                Exit::Failure => DecisionOutcome::Failed,
                Exit::TimedOut => DecisionOutcome::TimedOut,
                Exit::Cancelled => DecisionOutcome::Cancelled,
            };
            SuspendOutcome::Decision(outcome)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::wizard::ConfigWrite;

    #[test]
    fn approval_args_put_the_exact_id_after_double_dash() {
        assert_eq!(
            approval_args(Decision::Deny, "-apr_1"),
            vec![
                OsString::from("approval"),
                OsString::from("deny"),
                OsString::from("--"),
                OsString::from("-apr_1"),
            ]
        );
    }

    #[test]
    fn reauthentication_uses_the_headless_safe_device_flow() {
        assert_eq!(
            reauth_args(),
            vec![OsString::from("login"), OsString::from("--device")]
        );
    }

    #[test]
    fn missing_cli_fails_setup_honestly() {
        let dir = tempfile::tempdir().unwrap();
        let context = JobContext {
            paths: OwnMeshPaths::for_base(dir.path()),
            cli: Some(dir.path().join("no-such-ownmesh")),
            lang: Lang::EnUs,
        };
        let request = SetupRequest {
            control_plane_url: "https://mesh.example.test".into(),
            lang: Lang::EnUs,
            preset: ownmesh_policy::AccessPreset::Recommended,
            config: ConfigWrite::Keep,
            identity: Identity::Keep,
            install_agent: false,
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let outcome = run(&context, SuspendJob::Setup(request), &cancel);
        assert!(
            matches!(outcome, SuspendOutcome::Setup(SetupOutcome::Failed(_))),
            "a missing CLI must never look like a completed setup: {outcome:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cancel_kills_a_running_child() {
        let cancel = AtomicBool::new(true);
        let exit = run_step(
            Path::new("/bin/sleep"),
            &["5".into()],
            Stdio::null(),
            None,
            &cancel,
        );
        assert_eq!(exit, Exit::Cancelled);
    }

    #[cfg(unix)]
    #[test]
    fn stderr_capture_prefers_root_error_over_trailing_hint() {
        let cancel = AtomicBool::new(false);
        let (exit, summary) = run_step_with_stderr(
            Path::new("/bin/sh"),
            &[
                "-c".into(),
                "echo 'service start: launchctl bootstrap failed: 5: Input/output error' >&2; echo 'hint: check permissions' >&2; exit 1".into(),
            ],
            Stdio::null(),
            Some(Duration::from_secs(5)),
            &cancel,
        );
        assert_eq!(exit, Exit::Failure);
        assert!(
            summary.contains("launchctl bootstrap failed"),
            "expected concrete error line, got: {summary:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn stderr_step_times_out_on_hanging_child() {
        let cancel = AtomicBool::new(false);
        let (exit, _) = run_step_with_stderr(
            Path::new("/bin/sleep"),
            &["5".into()],
            Stdio::null(),
            Some(Duration::from_millis(150)),
            &cancel,
        );
        assert_eq!(exit, Exit::TimedOut);
    }
}
