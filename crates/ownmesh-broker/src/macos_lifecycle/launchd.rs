use super::{endpoint_socket_valid, InstallRecord, LABEL, PLIST, SOCKET};
use crate::serve::{prepare_unix_socket_path, UnixSocketSecurity};
use std::{path::Path, process::Command, time::Duration};

pub(super) fn start_service() -> Result<(), String> {
    if service_loaded() {
        launchctl(&["kickstart", "-k", &format!("system/{LABEL}")])
    } else {
        // RunAtLoad starts the freshly bootstrapped broker.
        launchctl(&["bootstrap", "system", PLIST])
    }
}

pub(super) fn stop_service() -> Result<(), String> {
    if service_loaded() {
        launchctl(&["bootout", &format!("system/{LABEL}")])?;
    }
    Ok(())
}

pub(super) fn service_loaded() -> bool {
    Command::new("/bin/launchctl")
        .args(["print", &format!("system/{LABEL}")])
        .output()
        .is_ok_and(|output| output.status.success())
}

fn launchctl(args: &[&str]) -> Result<(), String> {
    let output = Command::new("/bin/launchctl")
        .args(args)
        .output()
        .map_err(|error| format!("execute launchctl: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "launchctl {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

pub(super) fn wait_ready(record: &InstallRecord) -> Result<(), String> {
    for _ in 0..50 {
        if service_loaded()
            && endpoint_socket_valid(
                Path::new(SOCKET),
                record.daemon_uid,
                record.daemon_gid,
                0o600,
            )
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("macOS broker did not become ready with a custody-valid Unix socket".into())
}

pub(super) fn wait_stopped(uid: u32, gid: u32) -> Result<(), String> {
    let mut last_error = "macOS broker remained active after launchd bootout".to_owned();
    for _ in 0..50 {
        if !service_loaded() {
            // A forcibly stopped broker cannot run its socket drop guard. Never
            // unlink a live listener, even if launchd has unloaded its job.
            let security = UnixSocketSecurity {
                owner_uid: uid,
                group_gid: gid,
                mode: 0o600,
            };
            match prepare_unix_socket_path(Path::new(SOCKET), security) {
                Ok(()) => return Ok(()),
                Err(err) => last_error = err,
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(last_error)
}
