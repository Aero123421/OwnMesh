//! v2 CLI contract: one JSON object per invocation, strict values, and
//! recoverable paths that never print a failure they recovered from.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn ownmesh_bin() -> PathBuf {
    let mut path = std::env::current_exe().expect("test executable path");
    path.pop();
    if path.ends_with("deps") {
        path.pop();
    }
    path.join(format!("ownmesh{}", std::env::consts::EXE_SUFFIX))
}

fn run(base: &Path, args: &[&str]) -> (i32, String, String) {
    let output = Command::new(ownmesh_bin())
        .args(args)
        .env("HOME", base)
        .env("USERPROFILE", base)
        .env("OWNMESH_CONFIG_DIR", base.join("config"))
        .env("OWNMESH_STATE_DIR", base.join("state"))
        .env("OWNMESH_RUNTIME_DIR", base.join("run"))
        .env_remove("OWNMESH_CLIENT_CREDENTIAL")
        .env_remove("OWNMESH_ISSUER")
        .env("NO_COLOR", "1")
        .output()
        .expect("run ownmesh");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Owner-only temp root: setup's custody preflight refuses group-writable ancestors.
#[cfg(target_os = "linux")]
fn private_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    root
}

fn single_object(stdout: &str) -> Value {
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|err| panic!("stdout is not exactly one JSON object ({err}):\n{stdout}"))
}

#[cfg(target_os = "linux")]
#[test]
fn quickstart_json_emits_one_envelope_even_when_a_step_fails() {
    let root = private_root();
    let (code, stdout, stderr) = run(
        root.path(),
        &[
            "--json",
            "setup",
            "--non-interactive",
            "--control-plane-url",
            "http://127.0.0.1:9",
            "--quickstart",
            "--device-login",
        ],
    );
    assert_ne!(code, 0, "login against a closed port must fail: {stderr}");
    let value = single_object(&stdout);
    assert_eq!(value["ok"], false, "{value}");
    assert_eq!(value["exit_code"].as_i64(), Some(i64::from(code)));
    assert!(
        value["config_file"].is_string(),
        "setup result kept: {value}"
    );
    let steps = value["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 1, "stops at the first failed step: {value}");
    assert_eq!(steps[0]["step"], "login");
    assert!(value["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .contains("login"));
}

#[cfg(target_os = "linux")]
#[test]
fn setup_json_without_steps_stays_one_success_object() {
    let root = private_root();
    let (code, stdout, stderr) = run(
        root.path(),
        &[
            "--json",
            "setup",
            "--non-interactive",
            "--control-plane-url",
            "https://cp.example.test",
            "--policy-preset",
            "workspace-only",
        ],
    );
    assert_eq!(code, 0, "{stderr}");
    let value = single_object(&stdout);
    assert_eq!(value["ok"], true);
    assert_eq!(value["policy_preset"], "workspace_only");
}

#[test]
fn recoverable_config_error_prints_exactly_once() {
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("config.toml"), "not = [valid").unwrap();
    let (code, stdout, _) = run(root.path(), &["--json", "grants", "list"]);
    assert_ne!(code, 0);
    let value = single_object(&stdout);
    assert_eq!(value["error"]["code"], "OWNMESH_E_CONFIG_LOAD", "{value}");

    let (code, stdout, stderr) = run(root.path(), &["grants", "list"]);
    assert_ne!(code, 0);
    assert!(stdout.trim().is_empty(), "{stdout}");
    assert_eq!(
        stderr.matches("config load error").count(),
        1,
        "text mode must not repeat the failure:\n{stderr}"
    );
}

#[test]
fn invalid_enum_value_is_a_json_usage_error() {
    let root = tempfile::tempdir().unwrap();
    let (code, stdout, stderr) = run(root.path(), &["--json", "update", "channel", "canary"]);
    assert_eq!(code, 2);
    let value = single_object(&stdout);
    assert_eq!(value["error"]["code"], "OWNMESH_E_INVALID_ARGUMENT");
    assert!(stderr.contains("possible values"), "{stderr}");
    let (code, stdout, _) = run(root.path(), &["update", "channel", "canary"]);
    assert_eq!(code, 2);
    assert!(stdout.trim().is_empty());
}

#[test]
fn audit_verify_detects_tampering_offline() {
    let root = tempfile::tempdir().unwrap();
    let logs = root.path().join("logs");
    std::fs::create_dir_all(&logs).unwrap();
    let record = |seq: u64, prev: &str, event: &str| {
        let hash = sha256(&format!("ownmesh-audit-v1\n{seq}\n1\n{prev}\n{event}"));
        (
            serde_json::json!({ "seq": seq, "ts_ms": 1, "prev": prev, "event": event, "hash": hash })
                .to_string(),
            hash,
        )
    };
    let (first, h1) = record(1, &"0".repeat(64), "{\"a\":1}");
    let (second, _) = record(2, &h1, "{\"a\":2}");
    std::fs::write(logs.join("audit.jsonl"), format!("{first}\n{second}\n")).unwrap();
    let path = logs.to_str().unwrap();
    let (code, stdout, stderr) = run(root.path(), &["--json", "audit", "verify", "--path", path]);
    assert_eq!(code, 0, "{stdout}{stderr}");
    assert_eq!(single_object(&stdout)["records"], 2);

    std::fs::write(
        logs.join("audit.jsonl"),
        format!(
            "{first}\n{}\n",
            second.replace("\\\"a\\\":2", "\\\"a\\\":3")
        ),
    )
    .unwrap();
    let (code, stdout, _) = run(root.path(), &["--json", "audit", "verify", "--path", path]);
    assert_ne!(code, 0);
    assert_eq!(
        single_object(&stdout)["error"]["code"],
        "OWNMESH_E_AUDIT_CHAIN_BROKEN"
    );
}

#[test]
fn sandbox_doctor_reports_the_live_probe() {
    let root = tempfile::tempdir().unwrap();
    let (code, stdout, stderr) = run(root.path(), &["--json", "sandbox", "doctor"]);
    assert_eq!(code, 0, "{stderr}");
    let value = single_object(&stdout);
    assert!(value["sandbox"]["tier"].is_string(), "{value}");
    assert!(value["enforceable"].is_boolean());
}

fn sha256(text: &str) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    Sha256::digest(text.as_bytes())
        .iter()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}
