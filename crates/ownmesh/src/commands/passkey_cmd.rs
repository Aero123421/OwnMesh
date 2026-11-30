//! `ownmesh passkey`: owner passkey management on the control plane.
//!
//! `list`, `rename`, and `revoke` call `/v1/owner/passkeys` with the signed-in
//! bearer token through a redirect-free, bounded HTTP client; every returned
//! string is sanitized before display. `add` hands off to the browser, because
//! WebAuthn registration needs one. A control plane that does not serve the
//! API answers 404, which is reported as such rather than as success.

use super::mcp_client::{load_bound_access, McpClientError};
use crate::auth::SessionPaths;
use crate::cli::{Cli, PasskeyCmd};
use crate::output::{finish, safe, CliError, CommandOutput, Style, Table};
use ownmesh_client::{read_bounded, BoundedHttpClient};
use ownmesh_domain::ExitCode;
use serde_json::{json, Value};
use std::time::Duration;

const API_PATH: &str = "/v1/owner/passkeys";
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_LABEL_CHARS: usize = 64;

pub fn dispatch_passkey(cli: &Cli, cmd: &PasskeyCmd) -> Result<(), ExitCode> {
    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))
        .and_then(|runtime| runtime.block_on(run(cli, cmd)));
    finish(cli, result)
}

fn client_error(err: McpClientError) -> CliError {
    let mut error = CliError::new(err.code.as_str(), err.message, err.code.exit_code());
    if let Some(hint) = err.hint {
        error = error.hint(hint);
    }
    error
}

/// Credential ids are base64url WebAuthn ids.
fn validate_credential_id(id: &str) -> Result<(), CliError> {
    let ok = (1..=512).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    if ok {
        Ok(())
    } else {
        Err(CliError::usage(
            "invalid passkey id (expected a base64url credential id)",
        ))
    }
}

fn validate_label(label: &str) -> Result<(), CliError> {
    let count = label.chars().count();
    if label.trim() != label
        || count == 0
        || count > MAX_LABEL_CHARS
        || label.chars().any(char::is_control)
    {
        return Err(CliError::usage(format!(
            "label must be 1-{MAX_LABEL_CHARS} characters without control characters or surrounding spaces"
        )));
    }
    Ok(())
}

async fn run(cli: &Cli, cmd: &PasskeyCmd) -> Result<CommandOutput, CliError> {
    let session_paths =
        SessionPaths::discover().map_err(|err| CliError::usage(format!("path error: {err}")))?;
    let http = BoundedHttpClient::new(Duration::from_secs(30))
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
    let (token, issuer) = load_bound_access(&session_paths, http.client())
        .await
        .map_err(client_error)?;
    let settings = format!("{issuer}/settings/passkeys");
    match cmd {
        PasskeyCmd::Add => {
            let opened = !cli.json && webbrowser::open(&settings).is_ok();
            Ok(CommandOutput::new(
                json!({ "url": settings, "browser_opened": opened }),
                format!("Register the new passkey in your browser:\n  {settings}"),
            ))
        }
        PasskeyCmd::List => {
            let body = send(
                http.client().get(format!("{issuer}{API_PATH}")),
                &token,
                &settings,
            )
            .await?;
            Ok(render_list(&body))
        }
        PasskeyCmd::Rename { id, label } => {
            validate_credential_id(id)?;
            validate_label(label)?;
            let request = http
                .client()
                .patch(format!("{issuer}{API_PATH}/{id}"))
                .json(&json!({ "label": label }));
            send(request, &token, &settings).await?;
            Ok(CommandOutput::new(
                json!({ "id": id, "label": label, "renamed": true }),
                format!("passkey {} renamed", safe(id)),
            ))
        }
        PasskeyCmd::Revoke { id } => {
            validate_credential_id(id)?;
            let request = http.client().delete(format!("{issuer}{API_PATH}/{id}"));
            send(request, &token, &settings).await?;
            Ok(CommandOutput::new(
                json!({ "id": id, "revoked": true }),
                format!("passkey {} revoked", safe(id)),
            ))
        }
    }
}

async fn send(
    request: reqwest::RequestBuilder,
    token: &str,
    settings: &str,
) -> Result<Value, CliError> {
    let response = request.bearer_auth(token).send().await.map_err(|err| {
        CliError::exit(
            ExitCode::DeviceOffline,
            format!("control plane unreachable: {}", err.without_url()),
        )
    })?;
    let status = response.status().as_u16();
    let body = read_bounded(response, MAX_RESPONSE_BYTES)
        .await
        .map_err(|err| CliError::exit(ExitCode::DependencyUnavailable, err.to_string()))?;
    status_error(status, settings)?;
    if body.is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_slice(&body).map_err(|_| {
        CliError::exit(
            ExitCode::DependencyUnavailable,
            "control plane returned a non-JSON response",
        )
    })
}

fn status_error(status: u16, settings: &str) -> Result<(), CliError> {
    let error = match status {
        200..=299 => return Ok(()),
        401 => CliError::exit(
            ExitCode::Authentication,
            "control plane rejected the session",
        )
        .hint("run `ownmesh login`"),
        403 => CliError::exit(
            ExitCode::Authorization,
            "the signed-in principal may not manage owner passkeys",
        )
        .hint(format!(
            "passkey changes may need a fresh passkey step-up at {settings}"
        )),
        404 => CliError::new(
            "OWNMESH_E_PASSKEY_API_UNAVAILABLE",
            format!("this control plane does not serve {API_PATH} (or the passkey does not exist)"),
            ExitCode::DependencyUnavailable,
        )
        .hint(format!("manage passkeys in a browser at {settings}")),
        409 => CliError::exit(
            ExitCode::Conflict,
            "conflict (the last passkey cannot be revoked)",
        ),
        _ => CliError::exit(
            ExitCode::DependencyUnavailable,
            format!("control plane returned HTTP {status}"),
        ),
    };
    Err(error)
}

fn render_list(body: &Value) -> CommandOutput {
    let passkeys = body["passkeys"].as_array().cloned().unwrap_or_default();
    let field = |item: &Value, key: &str| {
        item[key]
            .as_str()
            .map(str::to_owned)
            .or_else(|| item[key].as_i64().map(|v| v.to_string()))
            .unwrap_or_else(|| "-".to_owned())
    };
    let mut table = Table::new(&["ID", "LABEL", "CREATED", "LAST USED"]);
    let mut rows = Vec::new();
    for item in &passkeys {
        let row = [
            field(item, "id"),
            field(item, "label"),
            field(item, "created_at"),
            field(item, "last_used_at"),
        ];
        rows.push(json!({
            "id": safe(&row[0]),
            "label": safe(&row[1]),
            "created_at": safe(&row[2]),
            "last_used_at": safe(&row[3]),
        }));
        table.row(&row);
    }
    let human = if passkeys.is_empty() {
        "(no passkeys)".to_owned()
    } else {
        table.render(Style::detect())
    };
    CommandOutput::new(json!({ "passkeys": rows }), human)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_labels_are_validated_before_any_request() {
        assert!(validate_credential_id("AbC-_09").is_ok());
        for bad in ["", "a/b", "a?b", "../x", "a b", &"a".repeat(513)] {
            assert!(validate_credential_id(bad).is_err(), "{bad:?}");
        }
        assert!(validate_label("Laptop Touch ID").is_ok());
        for bad in ["", " x", "x\u{1b}[2J", &"x".repeat(65)] {
            assert!(validate_label(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn status_codes_map_to_honest_errors() {
        assert!(status_error(204, "s").is_ok());
        assert_eq!(
            status_error(401, "s").unwrap_err().exit_code(),
            ExitCode::Authentication
        );
        assert_eq!(
            status_error(404, "s").unwrap_err().exit_code(),
            ExitCode::DependencyUnavailable
        );
        assert_eq!(
            status_error(409, "s").unwrap_err().exit_code(),
            ExitCode::Conflict
        );
    }

    #[test]
    fn list_output_is_sanitized() {
        let out = render_list(&json!({ "passkeys": [
            { "id": "k1", "label": "evil\u{1b}]52;c;AA\u{7}key", "created_at": 1_700_000_000 }
        ]}));
        assert!(out.human_text().contains("evilkey"));
        assert!(!out.human_text().contains('\u{1b}'));
    }
}
