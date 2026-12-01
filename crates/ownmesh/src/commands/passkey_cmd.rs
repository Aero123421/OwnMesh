//! `ownmesh passkey`: browser hand-off to owner passkey settings.
//!
//! The control plane manages owner passkeys only in the browser at
//! `<issuer>/settings/passkeys` (WebAuthn needs a browser, and every change
//! needs a fresh passkey step-up in the owner's browser session). There is no
//! bearer-token passkey API, so both subcommands resolve the signed-in issuer
//! and open that page instead of calling one.

use super::mcp_client::{load_bound_access, McpClientError};
use crate::auth::SessionPaths;
use crate::cli::{Cli, PasskeyCmd};
use crate::output::{finish, CliError, CommandOutput};
use ownmesh_client::BoundedHttpClient;
use ownmesh_domain::ExitCode;
use serde_json::json;
use std::time::Duration;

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

async fn run(cli: &Cli, cmd: &PasskeyCmd) -> Result<CommandOutput, CliError> {
    let session_paths =
        SessionPaths::discover().map_err(|err| CliError::usage(format!("path error: {err}")))?;
    let http = BoundedHttpClient::new(Duration::from_secs(30))
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
    let (_token, issuer) = load_bound_access(&session_paths, http.client())
        .await
        .map_err(client_error)?;
    let url = settings_url(&issuer);
    let opened = !cli.json && webbrowser::open(&url).is_ok();
    Ok(hand_off(cmd, &url, opened))
}

fn settings_url(issuer: &str) -> String {
    format!("{}/settings/passkeys", issuer.trim_end_matches('/'))
}

fn hand_off(cmd: &PasskeyCmd, url: &str, opened: bool) -> CommandOutput {
    let action = match cmd {
        PasskeyCmd::Add => "Register the new passkey in your browser",
        PasskeyCmd::Manage => "List, rename, or remove passkeys in your browser",
    };
    CommandOutput::new(
        json!({ "url": url, "browser_opened": opened }),
        format!("{action}:\n  {url}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hand_off_points_at_the_issuer_settings_page() {
        let url = settings_url("https://mesh.example.com/");
        assert_eq!(url, "https://mesh.example.com/settings/passkeys");
        for cmd in [PasskeyCmd::Add, PasskeyCmd::Manage] {
            let out = hand_off(&cmd, &url, false);
            assert!(out
                .human_text()
                .ends_with("\n  https://mesh.example.com/settings/passkeys"));
        }
    }
}
