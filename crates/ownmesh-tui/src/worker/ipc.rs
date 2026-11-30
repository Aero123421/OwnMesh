//! Local `ownmeshd` IPC with the same credential resolution as the CLI.
//!
//! The client presents `OWNMESH_CLIENT_CREDENTIAL` when set, otherwise the
//! daemon's owner-only `management-client.credential` delivery file, so a
//! running daemon is never misreported as unreachable for want of the
//! environment variable (#357).

use crate::model::DaemonInfo;
use crate::sanitize::SafeText;
use crate::state::{Fault, FaultKind};
use ownmesh_config::{load_config, OwnMeshPaths};
use ownmesh_ipc::{app_error, ClientIdentity, ClientOptions, Endpoint, IpcClient, IpcError};
use serde_json::Value;
use std::io::ErrorKind;
use std::time::Duration;

fn options() -> ClientOptions {
    ClientOptions {
        request_timeout: Duration::from_secs(3),
        max_reconnect_attempts: 1,
        reconnect_base_delay: Duration::from_millis(50),
    }
}

/// Map an IPC failure onto what the user can act on.
#[must_use]
pub fn classify(err: &IpcError) -> Fault {
    let kind = match err {
        IpcError::Unauthorized(_) => FaultKind::AgentRefused,
        IpcError::Remote { code, .. }
            if matches!(*code, app_error::UNAUTHORIZED | app_error::TOKEN_REVOKED) =>
        {
            FaultKind::AgentRefused
        }
        IpcError::Protocol(message) if message.contains(ownmesh_ipc::CLIENT_CREDENTIAL_ENV) => {
            FaultKind::AgentRefused
        }
        IpcError::Disconnected(_) | IpcError::Timeout => FaultKind::AgentOffline,
        IpcError::Io(io) => match io.kind() {
            ErrorKind::NotFound
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::UnexpectedEof => FaultKind::AgentOffline,
            ErrorKind::PermissionDenied => FaultKind::AgentRefused,
            _ => FaultKind::Other,
        },
        _ => FaultKind::Other,
    };
    Fault::new(kind, &ownmesh_diagnostics::redact_text(&err.to_string()))
}

fn client(paths: &OwnMeshPaths) -> Result<IpcClient, Fault> {
    let config = load_config(paths)
        .map_err(|err| Fault::new(FaultKind::Other, &format!("config: {err}")))?;
    let endpoint =
        Endpoint::configured_daemon(&paths.runtime_dir, config.service_socket.path.as_deref())
            .map_err(|err| classify(&err))?;
    IpcClient::new(
        endpoint,
        paths.runtime_dir.clone(),
        ClientIdentity::new(env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION")),
        options(),
    )
    .with_client_credential_from_env_or_management_file(&paths.state_dir)
    .map_err(|err| classify(&err))
}

/// `daemon.status`.
///
/// # Errors
///
/// Returns the classified IPC fault.
pub async fn status(paths: &OwnMeshPaths) -> Result<DaemonInfo, Fault> {
    let status = client(paths)?
        .status()
        .await
        .map_err(|err| classify(&err))?;
    Ok(DaemonInfo {
        version: SafeText::new(&status.version),
        pid: status.pid,
        state: SafeText::new(&status.state),
        endpoint: SafeText::new(&status.endpoint),
        uptime_secs: status.uptime_secs,
    })
}

/// One read-only JSON-RPC call.
///
/// # Errors
///
/// Returns the classified IPC fault.
pub async fn call(paths: &OwnMeshPaths, method: &str) -> Result<Value, Fault> {
    client(paths)?
        .call(method, None)
        .await
        .map_err(|err| classify(&err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_ipc::{reject_unknown_handler, AuthGate, IpcBus, IpcServer, ServerConfig};
    use std::sync::Arc;

    #[test]
    fn errors_map_to_actionable_kinds() {
        let offline = IpcError::Io(std::io::Error::from(ErrorKind::NotFound));
        assert_eq!(classify(&offline).kind, FaultKind::AgentOffline);
        assert_eq!(
            classify(&IpcError::Disconnected("x".into())).kind,
            FaultKind::AgentOffline
        );
        assert_eq!(
            classify(&IpcError::Unauthorized("no".into())).kind,
            FaultKind::AgentRefused
        );
        let revoked = IpcError::Remote {
            code: app_error::TOKEN_REVOKED,
            message: "revoked".into(),
        };
        assert_eq!(classify(&revoked).kind, FaultKind::AgentRefused);
        let remote = IpcError::Remote {
            code: app_error::INTERNAL,
            message: "\u{1b}]52;c;cHduZWQ=\u{7}boom".into(),
        };
        let fault = classify(&remote);
        assert_eq!(fault.kind, FaultKind::Other);
        assert!(!fault.detail.as_str().contains("52;"), "{}", fault.detail);
    }

    #[test]
    fn error_details_never_carry_bearer_material() {
        let leaky = IpcError::Protocol(
            "upstream said: Authorization: Bearer atk_secret refresh_token=rt_secret".into(),
        );
        let detail = classify(&leaky).detail.as_str().to_ascii_lowercase();
        assert!(!detail.contains("atk_secret"), "{detail}");
        assert!(!detail.contains("rt_secret"), "{detail}");
    }

    #[tokio::test]
    async fn missing_daemon_is_offline_not_empty() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        paths.ensure_layout().unwrap();
        let fault = status(&paths).await.unwrap_err();
        assert_eq!(fault.kind, FaultKind::AgentOffline, "{}", fault.detail);
    }

    #[tokio::test]
    async fn tui_client_fetches_daemon_status() {
        let dir = tempfile::tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        paths.ensure_layout().unwrap();
        let endpoint = Endpoint::default_for(&paths.runtime_dir, IpcBus::Daemon);
        let server = Arc::new(IpcServer::new(
            ServerConfig::new(endpoint, AuthGate::local_user(), "ownmeshd", "0.1.0"),
            reject_unknown_handler(),
        ));
        let serve = Arc::clone(&server);
        let handle = tokio::spawn(async move {
            let _ = serve.serve().await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let info = status(&paths).await.expect("status over IPC");
        assert_eq!(info.state.as_str(), "running");
        server.request_shutdown();
        let _ = handle.await;
    }
}
