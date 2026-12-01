//! `ownmesh privileged` — native broker lifecycle front-end.
//!
//! The actual authority stays in the root-owned `ownmesh-broker` program; this
//! command only locates that program and relays its verified lifecycle result.

use crate::cli::{Cli, PrivilegedCmd};
use ownmesh_domain::ExitCode;
use serde_json::{json, Value};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::path::PathBuf;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::process::Command;

pub fn dispatch_privileged(cli: &Cli, cmd: &PrivilegedCmd) -> Result<(), ExitCode> {
    match cmd {
        PrivilegedCmd::Install {
            daemon_uid,
            daemon_gid,
        } => run_install(cli, *daemon_uid, *daemon_gid),
        PrivilegedCmd::Status => run_status(cli),
        PrivilegedCmd::Uninstall => run_uninstall(cli),
    }
}

fn lifecycle_failure_json(command: &str, message: &str) -> Value {
    json!({
        "schema_version": 1,
        "status": "error",
        "command": command,
        "message": message,
        "broker": { "installed": false, "support": "unsupported", "network": "disabled" },
    })
}

fn run_install(
    cli: &Cli,
    daemon_uid: Option<u32>,
    daemon_gid: Option<u32>,
) -> Result<(), ExitCode> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if !effective_uid_is_root() {
            let message = "native privileged lifecycle requires root; re-run with sudo";
            emit_privileged_error(cli, "privileged broker install", message);
            return Err(ExitCode::UsageConfig);
        }
        let (uid, gid) = resolve_unix_daemon_identity(
            daemon_uid,
            daemon_gid,
            std::env::var("SUDO_UID").ok().as_deref(),
            std::env::var("SUDO_GID").ok().as_deref(),
        )
        .map_err(|message| {
            emit_privileged_error(cli, "privileged broker install", &message);
            ExitCode::UsageConfig
        })?;
        let uid_s = uid.to_string();
        let gid_s = gid.to_string();
        run_native_backend(
            cli,
            "privileged broker install",
            &["install", "--daemon-uid", &uid_s, "--daemon-gid", &gid_s],
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        if daemon_uid.is_some() || daemon_gid.is_some() {
            emit_privileged_error(
                cli,
                "privileged broker install",
                "--daemon-uid and --daemon-gid are only supported on Linux and macOS",
            );
            return Err(ExitCode::UsageConfig);
        }
        run_native_backend(cli, "privileged broker install", &["install"])
    }
}

#[cfg(any(test, target_os = "linux", target_os = "macos"))]
fn resolve_unix_daemon_identity(
    explicit_uid: Option<u32>,
    explicit_gid: Option<u32>,
    sudo_uid: Option<&str>,
    sudo_gid: Option<&str>,
) -> Result<(u32, u32), String> {
    let parse_env = |name: &str, raw: Option<&str>| -> Result<Option<u32>, String> {
        let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        raw.parse::<u32>()
            .map(Some)
            .map_err(|_| format!("invalid {name} environment value: {raw:?}"))
    };
    let uid = match explicit_uid {
        Some(v) => v,
        None => parse_env("SUDO_UID", sudo_uid)?.ok_or_else(|| {
            "Unix privileged broker install requires --daemon-uid and --daemon-gid (or non-root SUDO_UID/SUDO_GID via sudo)".to_string()
        })?,
    };
    let gid = match explicit_gid {
        Some(v) => v,
        None => parse_env("SUDO_GID", sudo_gid)?.ok_or_else(|| {
            "Unix privileged broker install requires --daemon-uid and --daemon-gid (or non-root SUDO_UID/SUDO_GID via sudo)".to_string()
        })?,
    };
    if uid == 0 || gid == 0 {
        return Err(
            "Unix privileged broker refuses root ownmeshd identity; pass non-root --daemon-uid and --daemon-gid".into(),
        );
    }
    Ok((uid, gid))
}

fn emit_privileged_error(cli: &Cli, command: &str, message: &str) {
    if cli.json {
        println!("{}", lifecycle_failure_json(command, message));
        crate::commands::fail::note_envelope_emitted();
    } else {
        eprintln!("{message}");
    }
}

fn run_status(cli: &Cli) -> Result<(), ExitCode> {
    run_native_backend(cli, "privileged broker status", &["status"])
}

fn run_uninstall(cli: &Cli) -> Result<(), ExitCode> {
    run_native_backend(cli, "privileged broker uninstall", &["uninstall"])
}

fn emit_backend_output(
    cli: &Cli,
    command: &str,
    output: &std::process::Output,
) -> Result<(), ExitCode> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if cli.json {
        println!(
            "{}",
            json!({
                "schema_version": 1,
                "ok": output.status.success(),
                "command": command,
                "stdout": stdout.trim(),
                "stderr": stderr.trim(),
            })
        );
        if !output.status.success() {
            crate::commands::fail::note_envelope_emitted();
        }
    } else {
        print!("{stdout}");
        eprint!("{stderr}");
    }
    if output.status.success() {
        Ok(())
    } else {
        Err(ExitCode::UsageConfig)
    }
}

fn run_native_backend(cli: &Cli, command: &str, args: &[&str]) -> Result<(), ExitCode> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if !effective_uid_is_root() {
            let message = "native privileged lifecycle requires root; re-run with sudo";
            emit_privileged_error(cli, command, message);
            return Err(ExitCode::UsageConfig);
        }
        let broker = broker_binary().map_err(|e| {
            emit_privileged_error(cli, command, &e);
            ExitCode::UsageConfig
        })?;
        let output = Command::new(broker).args(args).output().map_err(|e| {
            emit_privileged_error(cli, command, &format!("run native broker backend: {e}"));
            ExitCode::UsageConfig
        })?;
        emit_backend_output(cli, command, &output)
    }
    #[cfg(windows)]
    {
        let broker = broker_binary().map_err(|e| {
            emit_privileged_error(cli, command, &e);
            ExitCode::UsageConfig
        })?;
        let output = Command::new(broker).args(args).output().map_err(|e| {
            emit_privileged_error(cli, command, &format!("run native broker backend: {e}"));
            ExitCode::UsageConfig
        })?;
        emit_backend_output(cli, command, &output)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let message =
            "unsupported: native privileged broker lifecycle is unavailable on this platform";
        emit_privileged_error(cli, command, message);
        Err(ExitCode::UsageConfig)
    }
}

#[cfg(target_os = "linux")]
fn effective_uid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
        status
            .lines()
            .find(|line| line.starts_with("Uid:"))
            .and_then(|line| line.split_whitespace().nth(2))
            .is_some_and(|uid| uid == "0")
    })
}

#[cfg(target_os = "macos")]
fn effective_uid_is_root() -> bool {
    Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .is_ok_and(|output| output.status.success() && output.stdout == b"0\n")
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn broker_binary() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        if let Some(program_files) = std::env::var_os("ProgramFiles") {
            let installed = PathBuf::from(program_files)
                .join("OwnMesh")
                .join("ownmesh-broker.exe");
            if installed.is_file() {
                return Ok(installed);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let installed = PathBuf::from("/usr/lib/ownmesh/ownmesh-broker");
        if installed.is_file() {
            return Ok(installed);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let installed =
            PathBuf::from("/Library/PrivilegedHelperTools/dev.ownmesh.privileged-broker");
        if installed.is_file() {
            return Ok(installed);
        }
    }
    let ownmesh =
        std::env::current_exe().map_err(|e| format!("resolve ownmesh executable: {e}"))?;
    let sibling = ownmesh.with_file_name(if cfg!(windows) {
        "ownmesh-broker.exe"
    } else {
        "ownmesh-broker"
    });
    if sibling.is_file() {
        Ok(sibling)
    } else {
        Err(
            "ownmesh-broker was not found beside ownmesh or at the fixed native installation path"
                .into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_failure_payload_is_structured() {
        let v = lifecycle_failure_json("privileged broker install", "needs elevation");
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["status"], "error");
        assert_eq!(v["command"], "privileged broker install");
        assert!(
            v["message"].as_str().unwrap_or("").contains("elevation"),
            "{v}"
        );
        assert_eq!(v["broker"]["installed"], false);
    }

    #[test]
    fn json_uninstall_failure_payload_includes_command() {
        let v = lifecycle_failure_json(
            "privileged broker uninstall",
            "native service absence is not independently verified",
        );
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["status"], "error");
        assert_eq!(v["command"], "privileged broker uninstall");
        assert!(
            v["message"]
                .as_str()
                .unwrap_or("")
                .contains("native service absence is not independently verified"),
            "{v}"
        );
    }

    #[test]
    fn unix_daemon_identity_resolves_explicit_or_non_root_sudo() {
        assert_eq!(
            resolve_unix_daemon_identity(Some(1001), Some(1002), None, None).unwrap(),
            (1001, 1002)
        );
        assert_eq!(
            resolve_unix_daemon_identity(None, None, Some("501"), Some("20")).unwrap(),
            (501, 20)
        );
        assert!(resolve_unix_daemon_identity(None, None, None, None).is_err());
        assert!(resolve_unix_daemon_identity(Some(0), Some(1000), None, None).is_err());
        assert!(resolve_unix_daemon_identity(None, None, Some("0"), Some("0")).is_err());
    }
}
