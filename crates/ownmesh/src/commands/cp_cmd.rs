//! `ownmesh cp` and `ownmesh transfers`: one-command cross-device file copy.
//!
//! `cp` composes the public transfer MCP tools with auto-generated `UUIDv7`
//! idempotency keys. The coordinator is stepwise: `plan` returns the
//! transfer id (`operation_id`), and each `send` (always with the same key
//! for one transfer) advances it as far as authoritative state allows.
//! `--wait` keeps driving `send`/`status` until `data.transfer.state` is
//! terminal and exits non-zero unless it is `completed`.
//!
//! Destination handling stays inside the transfer contract:
//! - `fail` (default): an existing destination fails the transfer closed.
//! - `rename`: when the destination preflight fails, re-plan to
//!   `name (copy N).ext` (bounded). The public API reports this as
//!   `failed` at `destination_preflight` without saying why, so other
//!   destination-preflight failures also consume a retry.
//! - `overwrite`: compare-and-swap only, via `overwrite_expected_sha256`;
//!   there is no blind overwrite.
//!
//! Credential-like paths (`.env`, `id_rsa`, `.ssh/...`) are refused before
//! any request.

use super::mcp_client::{McpClientError, McpHttpClient};
use crate::cli::{Cli, CpArgs, OnConflict, TransfersArgs, TransfersCmd};
use crate::output::{finish, safe, CliError, CommandOutput, Style, Table};
use ownmesh_domain::ExitCode;
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};

const DEFAULT_WORKSPACE: &str = "ws_default";
const MAX_PATH_BYTES: usize = 4096;
const MAX_ID_BYTES: usize = 256;
const MAX_RENAME_ATTEMPTS: u32 = 3;
const POLL_INTERVAL: Duration = Duration::from_millis(500);
const TERMINAL_STATES: &[&str] = &["completed", "cancelled", "failed", "expired"];
/// States after the destination preflight passed.
const PAST_DESTINATION_PREFLIGHT: &[&str] = &["ready", "sending", "source_cleanup", "completed"];
const CREDENTIAL_DIRS: &[&str] = &[
    ".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".cargo",
];

/// A parsed `device:[ws_id/]path` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Endpoint {
    device: String,
    workspace: String,
    path: String,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_ID_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn parse_endpoint(raw: &str) -> Result<Endpoint, CliError> {
    let (device, rest) = raw.split_once(':').ok_or_else(|| {
        CliError::usage(format!(
            "`{}` must look like device:path or device:ws_id/path",
            safe(raw)
        ))
    })?;
    if !valid_id(device) {
        return Err(CliError::usage(format!(
            "invalid device id `{}`",
            safe(device)
        )));
    }
    let (workspace, path) = match rest.split_once('/') {
        Some((first, tail)) if first.starts_with("ws_") => (first, tail),
        _ => (DEFAULT_WORKSPACE, rest),
    };
    if !valid_id(workspace) {
        return Err(CliError::usage(format!(
            "invalid workspace id `{}`",
            safe(workspace)
        )));
    }
    validate_relative_path(path)?;
    Ok(Endpoint {
        device: device.to_owned(),
        workspace: workspace.to_owned(),
        path: path.to_owned(),
    })
}

fn validate_relative_path(path: &str) -> Result<(), CliError> {
    let shaped = !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    if !shaped {
        return Err(CliError::usage(
            "paths must be non-empty, workspace-relative, slash-separated, without traversal",
        ));
    }
    let sensitive = path.split('/').any(|part| {
        CREDENTIAL_DIRS.contains(&part.to_ascii_lowercase().as_str())
            || ownmesh_fs::looks_sensitive(Path::new(part))
    });
    if sensitive {
        return Err(CliError::new(
            "OWNMESH_E_SENSITIVE_PATH",
            format!("refusing to copy credential-like path `{}`", safe(path)),
            ExitCode::Authorization,
        )
        .hint("use `ownmesh transfer plan` explicitly if this file must move"));
    }
    Ok(())
}

/// `dir/name.ext` → `dir/name (copy N).ext`.
fn renamed(path: &str, attempt: u32) -> String {
    let (dir, file) = path.rsplit_once('/').map_or(("", path), |(d, f)| (d, f));
    let (stem, ext) = match file.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, Some(ext)),
        _ => (file, None),
    };
    let name = ext.map_or_else(
        || format!("{stem} (copy {attempt})"),
        |ext| format!("{stem} (copy {attempt}).{ext}"),
    );
    if dir.is_empty() {
        name
    } else {
        format!("{dir}/{name}")
    }
}

fn idempotency_key(step: &str) -> String {
    format!("cp-{step}-{}", uuid::Uuid::now_v7())
}

fn client_error(err: McpClientError) -> CliError {
    let mut error = CliError::new(err.code.as_str(), err.message, err.code.exit_code());
    if let Some(hint) = err.hint {
        error = error.hint(hint);
    }
    error
}

/// The transfer id from a plan envelope (`operation_id`).
fn transfer_id(plan: &Value) -> Option<String> {
    plan["operation_id"]
        .as_str()
        .or_else(|| plan["data"]["transfer"]["transfer_id"].as_str())
        .filter(|id| valid_id(id))
        .map(str::to_owned)
}

/// Public transfer metadata (`data.transfer`) from a send/status envelope.
fn transfer_meta(envelope: &Value) -> &Value {
    &envelope["data"]["transfer"]
}

fn transfer_state(envelope: &Value) -> &str {
    transfer_meta(envelope)["state"]
        .as_str()
        .unwrap_or("unknown")
}

fn runtime() -> Result<tokio::runtime::Runtime, CliError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))
}

pub fn run_cp(cli: &Cli, args: &CpArgs) -> Result<(), ExitCode> {
    let result = (|| {
        let source = parse_endpoint(&args.src)?;
        let destination = parse_endpoint(&args.dst)?;
        let expected = match (args.on_conflict, args.expected_sha256.as_deref()) {
            (OnConflict::Overwrite, Some(hash))
                if hash.len() == 64
                    && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
            {
                Some(hash.to_owned())
            }
            (OnConflict::Overwrite, _) => {
                return Err(CliError::usage(
                    "--on-conflict overwrite needs --expected-sha256 <64 lowercase hex> of the current destination",
                ));
            }
            (_, Some(_)) => {
                return Err(CliError::usage(
                    "--expected-sha256 is only valid with --on-conflict overwrite",
                ));
            }
            (_, None) => None,
        };
        runtime()?.block_on(copy(cli, args, &source, &destination, expected))
    })();
    finish(cli, result)
}

/// One planned transfer and the send key that drives it.
struct Planned {
    id: String,
    send_key: String,
}

async fn plan(
    client: &mut McpHttpClient,
    source: &Endpoint,
    destination: &Endpoint,
    target: &str,
    expected_sha256: Option<&str>,
) -> Result<Planned, CliError> {
    let mut args = json!({
        "action": "plan",
        "source_device_id": source.device,
        "destination_device_id": destination.device,
        "source_workspace_id": source.workspace,
        "destination_workspace_id": destination.workspace,
        "source_path": source.path,
        "destination_path": target,
        "idempotency_key": idempotency_key("plan"),
        "ttl_seconds": 3600,
    });
    if let Some(hash) = expected_sha256 {
        args["overwrite_expected_sha256"] = json!(hash);
    }
    let planned = client
        .call_tool_value(json!(1), "ownmesh_copy", args)
        .await
        .map_err(client_error)?;
    let id = transfer_id(&planned).ok_or_else(|| {
        CliError::exit(
            ExitCode::DependencyUnavailable,
            "transfer plan returned no usable transfer id",
        )
    })?;
    Ok(Planned {
        id,
        send_key: idempotency_key("send"),
    })
}

/// Drive `send` with the transfer's fixed key until `stop` accepts the state
/// or the deadline passes.
async fn drive(
    cli: &Cli,
    client: &mut McpHttpClient,
    planned: &Planned,
    deadline: Instant,
    stop: impl Fn(&str) -> bool,
) -> Result<Value, CliError> {
    let mut last_state = String::new();
    loop {
        let sent = client
            .call_tool_value(
                json!(2),
                "ownmesh_copy",
                json!({ "action": "send", "transfer_id": planned.id, "idempotency_key": planned.send_key }),
            )
            .await
            .map_err(client_error)?;
        let state = transfer_state(&sent).to_owned();
        if !cli.json && state != last_state {
            eprintln!("transfer {}: {}", safe(&planned.id), safe(&state));
            last_state.clone_from(&state);
        }
        if stop(&state) || TERMINAL_STATES.contains(&state.as_str()) {
            return Ok(sent);
        }
        if Instant::now() >= deadline {
            return Err(CliError::exit(
                ExitCode::TimeoutCancelled,
                format!(
                    "transfer {} is still `{}` after --timeout",
                    safe(&planned.id),
                    safe(&state)
                ),
            )
            .hint(format!(
                "continue with `ownmesh transfer status {}`",
                safe(&planned.id)
            )));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

fn destination_preflight_failed(envelope: &Value) -> bool {
    transfer_state(envelope) == "failed"
        && transfer_meta(envelope)["failure_phase"].as_str() == Some("destination_preflight")
}

/// Map a terminal non-success state to a failure.
fn terminal_failure(id: &str, envelope: &Value) -> Option<CliError> {
    let state = transfer_state(envelope);
    let phase = transfer_meta(envelope)["failure_phase"]
        .as_str()
        .unwrap_or("-");
    let exit = match state {
        "failed" if destination_preflight_failed(envelope) => ExitCode::Conflict,
        "failed" => ExitCode::DependencyUnavailable,
        "cancelled" | "expired" => ExitCode::TimeoutCancelled,
        _ => return None,
    };
    let error = CliError::new(
        "OWNMESH_E_TRANSFER_FAILED",
        format!(
            "transfer {} ended `{}` (at {})",
            safe(id),
            safe(state),
            safe(phase)
        ),
        exit,
    );
    Some(if exit == ExitCode::Conflict {
        error.hint("the destination may already exist; use --on-conflict rename, or overwrite with --expected-sha256")
    } else {
        error
    })
}

async fn copy(
    cli: &Cli,
    args: &CpArgs,
    source: &Endpoint,
    destination: &Endpoint,
    expected_sha256: Option<String>,
) -> Result<CommandOutput, CliError> {
    let mut client = McpHttpClient::from_configured_auth()
        .await
        .map_err(client_error)?;
    let deadline = Instant::now() + args.timeout;
    let rename = args.on_conflict == OnConflict::Rename;
    let mut target = destination.path.clone();
    let mut attempt = 0;
    let (planned, result) = loop {
        let planned = plan(
            &mut client,
            source,
            destination,
            &target,
            expected_sha256.as_deref(),
        )
        .await?;
        let result = if args.wait {
            drive(cli, &mut client, &planned, deadline, |_| false).await?
        } else if rename {
            drive(cli, &mut client, &planned, deadline, |state| {
                PAST_DESTINATION_PREFLIGHT.contains(&state)
            })
            .await?
        } else {
            drive(cli, &mut client, &planned, deadline, |_| true).await?
        };
        if rename && destination_preflight_failed(&result) && attempt < MAX_RENAME_ATTEMPTS {
            attempt += 1;
            target = renamed(&destination.path, attempt);
            continue;
        }
        break (planned, result);
    };
    if let Some(error) = terminal_failure(&planned.id, &result) {
        return Err(error);
    }
    let state = transfer_state(&result).to_owned();
    let renamed_to = (target != destination.path).then_some(target.clone());
    let mut human = format!(
        "{} {}:{} -> {}:{} ({})\n  transfer: {}",
        Style::detect().ok("copy"),
        safe(&source.device),
        safe(&source.path),
        safe(&destination.device),
        safe(&target),
        safe(&state),
        safe(&planned.id),
    );
    if renamed_to.is_some() {
        human.push_str("\n  note: the destination preflight failed; copied under a new name");
    }
    if state != "completed" {
        human.push_str(&format!(
            "\n  continue: ownmesh transfer send {} --idempotency-key {}",
            safe(&planned.id),
            safe(&planned.send_key)
        ));
    }
    Ok(CommandOutput::new(
        json!({
            "transfer_id": planned.id,
            "send_idempotency_key": planned.send_key,
            "source": { "device_id": source.device, "workspace_id": source.workspace, "path": source.path },
            "destination": { "device_id": destination.device, "workspace_id": destination.workspace, "path": target },
            "renamed_to": renamed_to,
            "state": state,
            "result": result,
        }),
        human,
    ))
}

pub fn run_transfers(cli: &Cli, args: &TransfersArgs) -> Result<(), ExitCode> {
    let result = runtime().and_then(|rt| {
        rt.block_on(async {
            let mut client = McpHttpClient::from_configured_auth().await.map_err(client_error)?;
            match &args.command {
                None | Some(TransfersCmd::Ls) => {
                    let value = client
                        .call_tool_value(
                            json!(1),
                            "ownmesh_artifact",
                            json!({ "action": "list", "limit": 50 }),
                        )
                        .await
                        .map_err(client_error)?;
                    Ok(render_list(value))
                }
                Some(TransfersCmd::Cancel { id }) => {
                    if !valid_id(id) {
                        return Err(CliError::usage("invalid transfer id"));
                    }
                    let value = client
                        .call_tool_value(
                            json!(1),
                            "ownmesh_copy",
                            json!({ "action": "cancel", "transfer_id": id, "idempotency_key": idempotency_key("cancel") }),
                        )
                        .await
                        .map_err(client_error)?;
                    Ok(CommandOutput::new(
                        json!({ "transfer_id": id, "result": value }),
                        format!("transfer {} cancelled", safe(id)),
                    ))
                }
            }
        })
    });
    finish(cli, result)
}

fn render_list(value: Value) -> CommandOutput {
    let items = value["data"]["transfers"]
        .as_array()
        .or_else(|| value["transfers"].as_array())
        .cloned()
        .unwrap_or_default();
    let text = |item: &Value, key: &str| item[key].as_str().unwrap_or("-").to_owned();
    let mut table = Table::new(&["ID", "STATE", "SOURCE", "DESTINATION"]);
    for item in &items {
        table.row(&[
            text(item, "transfer_id"),
            text(item, "state"),
            text(item, "source_device_id"),
            text(item, "destination_device_id"),
        ]);
    }
    let human = if items.is_empty() {
        "(no transfers)".to_owned()
    } else {
        table.render(Style::detect())
    };
    CommandOutput::new(json!({ "result": value }), human)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_and_explicit_workspace_endpoints() {
        assert_eq!(
            parse_endpoint("dev_a:notes/todo.md").unwrap(),
            Endpoint {
                device: "dev_a".into(),
                workspace: DEFAULT_WORKSPACE.into(),
                path: "notes/todo.md".into()
            }
        );
        assert_eq!(
            parse_endpoint("dev_b:ws_proj/src/main.rs").unwrap(),
            Endpoint {
                device: "dev_b".into(),
                workspace: "ws_proj".into(),
                path: "src/main.rs".into()
            }
        );
    }

    #[test]
    fn rejects_malformed_and_traversing_endpoints() {
        for bad in [
            "nodevice",
            ":a",
            "dev a:x",
            "dev:/etc/passwd",
            "dev:a/../b",
            "dev:a\\b",
            "dev:",
            "dev:a//b",
            "dev:ws_x/",
        ] {
            assert!(parse_endpoint(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn refuses_credential_like_paths() {
        for bad in [
            "dev:.env",
            "dev:proj/.ssh/config",
            "dev:keys/id_rsa",
            "dev:ws_x/.aws/credentials",
            "dev:.cargo/config.toml",
            "dev:proj/.CARGO/config.toml",
        ] {
            let err = parse_endpoint(bad).unwrap_err();
            assert_eq!(err.exit_code(), ExitCode::Authorization, "{bad:?}");
        }
    }

    #[test]
    fn rename_inserts_copy_suffix_before_extension() {
        assert_eq!(renamed("a/b/report.pdf", 1), "a/b/report (copy 1).pdf");
        assert_eq!(renamed("Makefile", 2), "Makefile (copy 2)");
        assert_eq!(renamed(".bashrc", 1), ".bashrc (copy 1)");
    }

    #[test]
    fn plan_id_and_terminal_states_follow_the_public_envelope() {
        let planned =
            json!({ "operation_id": "op_123", "data": { "transfer": { "state": "planned" } } });
        assert_eq!(transfer_id(&planned).as_deref(), Some("op_123"));
        assert_eq!(transfer_id(&json!({ "operation_id": "" })), None);

        let completed =
            json!({ "data": { "transfer": { "state": "completed", "terminal": true } } });
        assert!(terminal_failure("op", &completed).is_none());
        let exists = json!({ "data": { "transfer": { "state": "failed", "failure_phase": "destination_preflight" } } });
        assert!(destination_preflight_failed(&exists));
        assert_eq!(
            terminal_failure("op", &exists).unwrap().exit_code(),
            ExitCode::Conflict
        );
        let source = json!({ "data": { "transfer": { "state": "failed", "failure_phase": "source_preflight" } } });
        assert!(!destination_preflight_failed(&source));
        assert_eq!(
            terminal_failure("op", &source).unwrap().exit_code(),
            ExitCode::DependencyUnavailable
        );
        let cancelled = json!({ "data": { "transfer": { "state": "cancelled" } } });
        assert_eq!(
            terminal_failure("op", &cancelled).unwrap().exit_code(),
            ExitCode::TimeoutCancelled
        );
    }

    #[test]
    fn idempotency_keys_are_unique_uuid_v7() {
        let a = idempotency_key("plan");
        let b = idempotency_key("plan");
        assert_ne!(a, b);
        let uuid = uuid::Uuid::parse_str(a.trim_start_matches("cp-plan-")).unwrap();
        assert_eq!(uuid.get_version_num(), 7);
    }
}
