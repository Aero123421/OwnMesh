//! macOS LaunchAgent (`launchctl`) lifecycle for `ownmeshd`.
//!
//! Extracted from `platform.rs` so every launchd state transition (domain
//! selection, already-loaded `start`, async `bootout` teardown wait, and
//! fail-closed `uninstall`) can be unit-tested on all platforms and verified
//! live on macOS CI.

use super::descriptor::{render_launch_agent_plist, ServicePaths, SERVICE_LABEL};
#[cfg(target_os = "macos")]
use super::platform::RealProcessRunner;
use super::platform::{
    classify_unload_probe, CommandOutput, ProcessRunner, ServiceStatusSnapshot, UnloadProof,
};
use ownmesh_persist::write_atomically;
#[cfg(target_os = "macos")]
use std::env;
use std::fs;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

#[cfg(target_os = "macos")]
const UNLOAD_POLL_ATTEMPTS: usize = 40;
#[cfg(not(target_os = "macos"))]
const UNLOAD_POLL_ATTEMPTS: usize = 4;

#[cfg(target_os = "macos")]
const UNLOAD_POLL_DELAY: Duration = Duration::from_millis(50);

const BOOTSTRAP_RETRY_ATTEMPTS: usize = 4;

#[cfg(target_os = "macos")]
const BOOTSTRAP_RETRY_DELAY: Duration = Duration::from_millis(150);

#[cfg(target_os = "macos")]
pub(super) fn launch_agent_path() -> Result<PathBuf, String> {
    let home = env::var_os("HOME").ok_or_else(|| "HOME is not set".to_string())?;
    Ok(PathBuf::from(home)
        .join("Library/LaunchAgents")
        .join(format!("{SERVICE_LABEL}.plist")))
}

#[cfg(target_os = "macos")]
fn user_id_string() -> Result<String, String> {
    let out = RealProcessRunner.run("id", &["-u"])?;
    if !out.success() {
        return Err(format!("id -u failed: {}", out.stderr));
    }
    let uid = out.stdout.trim();
    if uid.is_empty() || !uid.chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid uid: {uid}"));
    }
    Ok(uid.to_string())
}

/// launchd reports an absent job/service in several wordings; all mean the
/// requested state is already reached, which is idempotent success.
pub(super) fn launchctl_absent(out: &CommandOutput) -> bool {
    let text = format!("{}{}", out.stdout, out.stderr).to_ascii_lowercase();
    text.contains("no such process")
        || text.contains("could not find specified service")
        || text.contains("not find service")
        || text.contains("no such file or directory")
}

pub(super) fn launchctl_already_loaded(out: &CommandOutput) -> bool {
    let text = format!("{}{}", out.stdout, out.stderr).to_ascii_lowercase();
    text.contains("already bootstrapped") || text.contains("service already loaded")
}

/// Modern macOS `launchctl bootstrap` returns `5: Input/output error` or
/// `37: Operation already in progress` both when a job is already loaded and
/// during the short async teardown window right after `bootout`.
fn launchctl_transient_bootstrap(out: &CommandOutput) -> bool {
    let text = format!("{}{}", out.stdout, out.stderr).to_ascii_lowercase();
    text.contains("input/output error")
        || text.contains("operation already in progress")
        || text.contains("service is currently in the process of being removed")
}

/// Choose the active user launchd domain (`gui/<uid>` when an Aqua GUI session
/// exists, otherwise `user/<uid>` for SSH/headless sessions).
pub(super) fn resolve_launchd_domain(runner: &impl ProcessRunner, uid: &str) -> String {
    let gui = format!("gui/{uid}");
    if matches!(runner.run("launchctl", &["print", &gui]), Ok(out) if out.success()) {
        return gui;
    }
    let user = format!("user/{uid}");
    if matches!(runner.run("launchctl", &["print", &user]), Ok(out) if out.success()) {
        return user;
    }
    gui
}

fn job_is_loaded(runner: &impl ProcessRunner, target: &str) -> bool {
    matches!(runner.run("launchctl", &["print", target]), Ok(out) if out.success())
}

fn wait_until_unloaded(
    runner: &impl ProcessRunner,
    target: &str,
    attempts: usize,
    delay: Duration,
) -> (UnloadProof, Result<CommandOutput, String>) {
    let mut last_probe = runner.run("launchctl", &["print", target]);
    let mut proof = classify_unload_probe(&last_probe);
    for _ in 1..attempts {
        if proof != UnloadProof::StillLoaded {
            break;
        }
        if !delay.is_zero() {
            thread::sleep(delay);
        }
        last_probe = runner.run("launchctl", &["print", target]);
        proof = classify_unload_probe(&last_probe);
    }
    (proof, last_probe)
}

fn require_unloaded(
    runner: &impl ProcessRunner,
    target: &str,
    attempts: usize,
    delay: Duration,
    action_context: &str,
) -> Result<(), String> {
    let (proof, probe) = wait_until_unloaded(runner, target, attempts, delay);
    match proof {
        UnloadProof::Unloaded => Ok(()),
        UnloadProof::StillLoaded => Err(format!(
            "LaunchAgent job is still loaded after bootout; {action_context}"
        )),
        UnloadProof::Unknown => {
            let detail = match &probe {
                Ok(out) => format!(
                    "status {}: {}{}",
                    out.status,
                    out.stdout.trim(),
                    out.stderr.trim()
                ),
                Err(error) => error.clone(),
            };
            Err(format!(
                "launchctl print could not confirm the job is unloaded ({detail}); {action_context}"
            ))
        }
    }
}

fn bootstrap_with_retry(
    runner: &impl ProcessRunner,
    domain: &str,
    target: &str,
    plist_str: &str,
    retry_delay: Duration,
    allow_already_loaded: bool,
) -> Result<(), String> {
    let mut last_err = String::new();
    for attempt in 0..BOOTSTRAP_RETRY_ATTEMPTS {
        let out = runner.run("launchctl", &["bootstrap", domain, plist_str])?;
        if out.success()
            || (allow_already_loaded
                && (launchctl_already_loaded(&out) || job_is_loaded(runner, target)))
        {
            return Ok(());
        }
        last_err = format!("launchctl bootstrap failed: {}{}", out.stdout, out.stderr);
        if attempt + 1 < BOOTSTRAP_RETRY_ATTEMPTS && launchctl_transient_bootstrap(&out) {
            if !retry_delay.is_zero() {
                let factor = u32::try_from(attempt + 1).unwrap_or(1);
                thread::sleep(retry_delay.saturating_mul(factor));
            }
            continue;
        }
        break;
    }
    Err(last_err)
}

pub(super) fn install_macos_in(
    runner: &impl ProcessRunner,
    paths: &ServicePaths,
    plist_path: &Path,
    uid: &str,
    poll_delay: Duration,
    retry_delay: Duration,
) -> Result<(), String> {
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create LaunchAgents: {e}"))?;
    }

    let domain = resolve_launchd_domain(runner, uid);
    let target = format!("{domain}/{SERVICE_LABEL}");
    let plist_str = plist_path.display().to_string();

    // Unload any previous instance by target before replacing the plist so
    // descriptor changes cannot break `bootout`, and fail closed unless
    // launchd confirms teardown completed before overwriting or bootstrapping.
    if job_is_loaded(runner, &target) {
        let out = runner.run("launchctl", &["bootout", &target])?;
        if !out.success() && !launchctl_absent(&out) {
            if plist_path.is_file() {
                let fallback = runner.run("launchctl", &["bootout", &domain, &plist_str])?;
                if !fallback.success() && !launchctl_absent(&fallback) {
                    return Err(format!(
                        "launchctl bootout failed before reinstall; existing LaunchAgent left untouched: {}{}{}{}",
                        out.stdout, out.stderr, fallback.stdout, fallback.stderr
                    ));
                }
            } else {
                return Err(format!(
                    "launchctl bootout failed before reinstall: {}{}",
                    out.stdout, out.stderr
                ));
            }
        }
        require_unloaded(
            runner,
            &target,
            UNLOAD_POLL_ATTEMPTS,
            poll_delay,
            "existing LaunchAgent left untouched so install can be retried",
        )?;
    }

    let body = render_launch_agent_plist(paths);
    write_atomically(plist_path, body.as_bytes()).map_err(|e| format!("write plist: {e}"))?;

    // Clear any persisted launchd disabled override before loading the job.
    let _ = runner.run("launchctl", &["enable", &target]);
    bootstrap_with_retry(runner, &domain, &target, &plist_str, retry_delay, false)?;
    let _ = runner.run("launchctl", &["enable", &target]);
    Ok(())
}

pub(super) fn start_macos_in(
    runner: &impl ProcessRunner,
    plist_path: &Path,
    uid: &str,
    retry_delay: Duration,
) -> Result<(), String> {
    let domain = resolve_launchd_domain(runner, uid);
    let target = format!("{domain}/{SERVICE_LABEL}");
    let plist_str = plist_path.display().to_string();

    let enable = runner.run("launchctl", &["enable", &target])?;
    if !enable.success() && !launchctl_absent(&enable) {
        return Err(format!(
            "launchctl enable failed: {}{}",
            enable.stdout, enable.stderr
        ));
    }

    // Check liveness first: calling `launchctl bootstrap` on a job that
    // `service install` just loaded fails with `5: Input/output error` on
    // modern macOS instead of reporting "already bootstrapped".
    if !job_is_loaded(runner, &target) {
        bootstrap_with_retry(runner, &domain, &target, &plist_str, retry_delay, true)?;
    }

    let out = runner.run("launchctl", &["kickstart", "-k", &target])?;
    if out.success() {
        Ok(())
    } else {
        Err(format!(
            "launchctl kickstart failed: {}{}",
            out.stdout, out.stderr
        ))
    }
}

pub(super) fn stop_macos_in(
    runner: &impl ProcessRunner,
    plist_path: &Path,
    uid: &str,
    poll_delay: Duration,
) -> Result<(), String> {
    // The shipped LaunchAgent relaunches after a failed exit, so a signal is
    // not a reliable stop: launchd may relaunch it. Boot the job out of the
    // user domain, keeping the plist on disk so `start` can bootstrap it again.
    let domain = resolve_launchd_domain(runner, uid);
    let target = format!("{domain}/{SERVICE_LABEL}");
    let plist_str = plist_path.display().to_string();

    let out = runner.run("launchctl", &["bootout", &target])?;
    if !out.success() && !launchctl_absent(&out) {
        let fallback = runner.run("launchctl", &["bootout", &domain, &plist_str])?;
        if !fallback.success() && !launchctl_absent(&fallback) {
            return Err(format!(
                "launchctl bootout failed: {}{}{}{}",
                out.stdout, out.stderr, fallback.stdout, fallback.stderr
            ));
        }
    }
    require_unloaded(
        runner,
        &target,
        UNLOAD_POLL_ATTEMPTS,
        poll_delay,
        "stop failed closed because the LaunchAgent may still be active",
    )?;
    Ok(())
}

pub(super) fn uninstall_macos_in(
    runner: &impl ProcessRunner,
    plist_path: &Path,
    uid: &str,
    poll_delay: Duration,
) -> Result<(), String> {
    let domain = resolve_launchd_domain(runner, uid);
    let target = format!("{domain}/{SERVICE_LABEL}");
    let plist_str = plist_path.display().to_string();

    // The descriptor is removed only after launchd confirms the job is gone.
    // Deleting the plist first would hide a failed bootout behind an
    // "installed: false" probe while the process kept running (#147).
    let out = runner.run("launchctl", &["bootout", &target])?;
    if !out.success() && !launchctl_absent(&out) {
        let fallback = runner.run("launchctl", &["bootout", &domain, &plist_str])?;
        if !fallback.success() && !launchctl_absent(&fallback) {
            return Err(format!(
                "launchctl bootout failed; LaunchAgent left installed so uninstall can be retried: {}{}{}{}",
                out.stdout, out.stderr, fallback.stdout, fallback.stderr
            ));
        }
    }
    require_unloaded(
        runner,
        &target,
        UNLOAD_POLL_ATTEMPTS,
        poll_delay,
        "LaunchAgent left installed so uninstall can be retried",
    )?;

    match fs::remove_file(plist_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("remove plist: {e}")),
    }
    Ok(())
}

pub(super) fn probe_macos_in(
    runner: &impl ProcessRunner,
    plist_path: &Path,
    uid: &str,
) -> ServiceStatusSnapshot {
    let installed = plist_path.is_file();
    let domain = resolve_launchd_domain(runner, uid);
    let label_target = format!("{domain}/{SERVICE_LABEL}");
    let out = runner.run("launchctl", &["print", &label_target]);
    let running = match out {
        Ok(o) if o.success() => {
            let lower = o.stdout.to_ascii_lowercase();
            Some(lower.contains("state = running") || lower.contains("pid = "))
        }
        _ => {
            if installed {
                Some(false)
            } else {
                None
            }
        }
    };
    ServiceStatusSnapshot {
        platform: "macos".into(),
        supported: true,
        installed,
        running,
        unit_path: Some(plist_path.display().to_string()),
        message: None,
        hardening: None,
        linger: None,
    }
}

#[cfg(target_os = "macos")]
pub(super) fn install_macos(
    runner: &impl ProcessRunner,
    paths: &ServicePaths,
) -> Result<(), String> {
    let plist_path = launch_agent_path()?;
    let uid = user_id_string()?;
    install_macos_in(
        runner,
        paths,
        &plist_path,
        &uid,
        UNLOAD_POLL_DELAY,
        BOOTSTRAP_RETRY_DELAY,
    )
}

#[cfg(target_os = "macos")]
pub(super) fn start_macos(runner: &impl ProcessRunner) -> Result<(), String> {
    let plist_path = launch_agent_path()?;
    let uid = user_id_string()?;
    start_macos_in(runner, &plist_path, &uid, BOOTSTRAP_RETRY_DELAY)
}

#[cfg(target_os = "macos")]
pub(super) fn stop_macos(runner: &impl ProcessRunner) -> Result<(), String> {
    let plist_path = launch_agent_path()?;
    let uid = user_id_string()?;
    stop_macos_in(runner, &plist_path, &uid, UNLOAD_POLL_DELAY)
}

#[cfg(target_os = "macos")]
pub(super) fn uninstall_macos(runner: &impl ProcessRunner) -> Result<(), String> {
    let plist_path = launch_agent_path()?;
    let uid = user_id_string()?;
    uninstall_macos_in(runner, &plist_path, &uid, UNLOAD_POLL_DELAY)
}

#[cfg(target_os = "macos")]
pub(super) fn probe_macos(runner: &impl ProcessRunner) -> Result<ServiceStatusSnapshot, String> {
    let plist_path = launch_agent_path()?;
    let uid = user_id_string().unwrap_or_else(|_| "?".into());
    Ok(probe_macos_in(runner, &plist_path, &uid))
}

#[cfg(test)]
#[path = "macos_tests.rs"]
mod tests;
