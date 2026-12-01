//! Remote wipe: the signed `/wipe-ack` and idempotent local erasure
//! (#413 P0-2, #248).
//!
//! Order on a `control.wipe` (or a 410 carrying a wipe tombstone):
//!
//! 1. `wiped.flag` is written with `erase: true` (see `agent_containment.rs`);
//! 2. the Agent POSTs an Ed25519-signed acknowledgment while it still holds
//!    the device key (bounded, best-effort);
//! 3. the daemon erases local secrets and runtime state, then exits 78.
//!
//! A crash anywhere after step 1 converges: every start re-runs the erasure
//! before anything else touches the keystore, and exits 78 again.

use super::containment::{self, WipedFlag};
use super::dial::{dial_via_edge, unbracketed_host};
use super::{keychain_service, AgentTransportConfig};
use ownmesh_config::{OwnMeshConfig, OwnMeshPaths};
use ownmesh_identity::{
    load_device_credential, DeviceKeyPair, PreferredSecretStore, SecretPurpose, SecretStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

/// Whole budget for the acknowledgment (dial, TLS, request, status line).
const WIPE_ACK_TIMEOUT: Duration = Duration::from_secs(10);
/// Only the status line is needed; never buffer an unbounded answer.
const MAX_ACK_RESPONSE_BYTES: usize = 1024;

/// Every keychain/keystore secret OwnMesh stores.
const SECRET_PURPOSES: [SecretPurpose; 6] = [
    SecretPurpose::DevicePrivateKey,
    SecretPurpose::DevicePrivateKeyPending,
    SecretPurpose::DeviceCredential,
    SecretPurpose::DeviceEnrollmentProof,
    SecretPurpose::HumanRefreshToken,
    SecretPurpose::NotifyWebhookTargets,
];
/// State files holding credentials, tokens, or operation results.
const STATE_FILES: [&str; 5] = [
    "auth_session.json",
    "op-journal.json",
    "client-credentials.json",
    "management-client.credential",
    "agent-transport-state.json",
];
/// State directories: the encrypted keystore fallback (`.oms`, `.unlock`),
/// the session spool, and transfer journals with their `.part` plaintext.
const STATE_DIRS: [&str; 3] = ["keystore", "sessions", "transfers"];

/// Server-signed containment tombstone (`packages/control-plane/src/tombstone.ts`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Tombstone {
    v: u8,
    device_id: String,
    tenant_id: String,
    mode: String,
    contained_at_ms: u64,
    sig: String,
}

impl Tombstone {
    /// The tombstone in `value` when it orders a wipe of `device_id`; any
    /// other mode, device, or shape is not a wipe.
    pub(super) fn wipe_for(value: &Value, device_id: &str) -> Option<Self> {
        let tombstone: Self = serde_json::from_value(value.clone()).ok()?;
        let sig_ok = tombstone.sig.len() == 43
            && tombstone
                .sig
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        (tombstone.v == 2
            && tombstone.mode == "wipe"
            && tombstone.device_id == device_id
            && tombstone.contained_at_ms > 0
            && sig_ok)
            .then_some(tombstone)
    }
}

/// Canonical bytes the device signs (`wipeAckMessage` in `tombstone.ts`).
pub(super) fn wipe_ack_message(device_id: &str, tombstone_sig: &str, acked_at_ms: u64) -> String {
    format!("ownmesh.wipe-ack/v2\n{device_id}\n{tombstone_sig}\n{acked_at_ms}")
}

/// `POST /v1/devices/:id/wipe-ack` body. `acked_at_ms` is clamped to the
/// containment time because the Worker rejects an earlier acknowledgment.
pub(super) fn wipe_ack_body(
    key: &DeviceKeyPair,
    device_id: &str,
    tombstone: &Tombstone,
    now_ms: u64,
) -> Value {
    let acked_at_ms = now_ms.max(tombstone.contained_at_ms);
    let message = wipe_ack_message(device_id, &tombstone.sig, acked_at_ms);
    json!({
        "acked_at_ms": acked_at_ms,
        "tombstone_sig": tombstone.sig,
        "signature": hex::encode(key.sign(message.as_bytes()).expose()),
    })
}

/// Send the signed acknowledgment; returns the HTTP status.
pub(super) async fn send_wipe_ack(
    config: &AgentTransportConfig,
    tombstone: &Tombstone,
) -> Result<u16, String> {
    let now_ms = u64::try_from(config.edge.now().date_time().unix_timestamp_nanos() / 1_000_000)
        .unwrap_or_default();
    let body = wipe_ack_body(&config.key, config.device_id.as_str(), tombstone, now_ms);
    let raw = format!(
        "{}/v1/devices/{}/wipe-ack",
        config.issuer.trim_end_matches('/'),
        config.device_id.as_str()
    );
    let url = Url::parse(&raw).map_err(|error| format!("wipe-ack URL: {error}"))?;
    tokio::time::timeout(WIPE_ACK_TIMEOUT, post_json(config, &url, &body.to_string()))
        .await
        .map_err(|_| format!("wipe-ack timed out after {WIPE_ACK_TIMEOUT:?}"))?
}

async fn post_json(config: &AgentTransportConfig, url: &Url, body: &str) -> Result<u16, String> {
    let host = url.host_str().ok_or("wipe-ack URL has no host")?;
    let port = url
        .port_or_known_default()
        .ok_or("wipe-ack URL has no port")?;
    let authority = url
        .port()
        .map_or_else(|| host.to_owned(), |p| format!("{host}:{p}"));
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: ownmeshd/{}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        url.path(),
        env!("CARGO_PKG_VERSION"),
        body.len(),
    );
    let stream = dial_via_edge(host, port, "wipe-ack connect failed", &config.edge).await?;
    match url.scheme() {
        "https" => {
            let tls = tokio_rustls::TlsConnector::from(config.edge.tls_client_config()?);
            let name = rustls::pki_types::ServerName::try_from(unbracketed_host(host).to_owned())
                .map_err(|error| format!("wipe-ack TLS name: {error}"))?;
            let stream = tls
                .connect(name, stream)
                .await
                .map_err(|error| format!("wipe-ack TLS: {error}"))?;
            exchange(stream, &request).await
        }
        "http" => exchange(stream, &request).await,
        other => Err(format!("wipe-ack scheme {other} is unsupported")),
    }
}

/// Write `request` and parse the status code of the bounded answer.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &str,
) -> Result<u16, String> {
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| format!("wipe-ack send: {error}"))?;
    stream
        .flush()
        .await
        .map_err(|error| format!("wipe-ack send: {error}"))?;
    let mut head = Vec::with_capacity(128);
    let mut limited = stream.take(MAX_ACK_RESPONSE_BYTES as u64);
    let mut chunk = [0_u8; 256];
    while !head.windows(2).any(|w| w == b"\r\n") {
        let read = limited
            .read(&mut chunk)
            .await
            .map_err(|error| format!("wipe-ack answer: {error}"))?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&chunk[..read]);
    }
    let line = String::from_utf8_lossy(&head);
    line.strip_prefix("HTTP/1.")
        .and_then(|rest| rest.get(2..5))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "wipe-ack answer has no HTTP status line".to_owned())
}

/// What one erasure pass removed and what it could not.
#[derive(Debug, Default)]
pub struct WipeReport {
    /// Items removed in this pass (already-absent items are not listed).
    pub erased: Vec<String>,
    /// Items that still exist after the pass, with the error text.
    pub failed: Vec<String>,
}

/// Erase every local secret and runtime artefact (#413 P0-2). Idempotent and
/// best-effort: `NotFound` is success and failures are reported, never fatal.
/// `wiped.flag` always exists afterwards and the process is marked for exit 78.
pub fn wipe_local_state(state_dir: &Path, store: &dyn SecretStore) -> WipeReport {
    let mut report = WipeReport::default();
    for purpose in SECRET_PURPOSES {
        let present = store.load(purpose).ok().flatten().is_some();
        match store.delete(purpose) {
            Ok(()) if present => report.erased.push(format!("secret:{}", purpose.account())),
            Ok(()) => {}
            Err(error) => report
                .failed
                .push(format!("secret:{}: {error}", purpose.account())),
        }
    }
    let remove = |name: &str, dir: bool| {
        let path = state_dir.join(name);
        let result = if dir {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match result {
            Ok(()) => Some(Ok(name.to_owned())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => Some(Err(format!("{name}: {error}"))),
        }
    };
    let outcomes = STATE_FILES
        .iter()
        .filter_map(|name| remove(name, false))
        .chain(STATE_DIRS.iter().filter_map(|name| remove(name, true)));
    for outcome in outcomes {
        match outcome {
            Ok(name) => report.erased.push(name),
            Err(error) => report.failed.push(error),
        }
    }
    if let Err(error) = containment::ensure_wiped_flag(state_dir) {
        report.failed.push(error);
    }
    report
}

/// Startup / post-wipe gate. `true` when a wipe is recorded for this device:
/// a pending erasure is re-run and the process must exit 78 (#413 P1). A flag
/// for a different, re-enrolled device id is stale and ignored.
pub fn enforce_persisted_wipe(paths: &OwnMeshPaths, cfg: Option<&OwnMeshConfig>) -> bool {
    if containment::wiped_flag(&paths.state_dir).is_none() {
        return false;
    }
    let fallback_cfg = OwnMeshConfig::default();
    let effective_cfg = cfg.unwrap_or(&fallback_cfg);
    let store = PreferredSecretStore::open(keychain_service(effective_cfg), paths.keystore_dir())
        .map_err(|error| tracing::error!(%error, "open secret store during wipe"))
        .ok();
    enforce_wipe_with(
        &paths.state_dir,
        store.as_ref().map(|s| s as &dyn SecretStore),
    )
}

/// [`enforce_persisted_wipe`] against an explicit store. Without a store the
/// file-level erasure (including the keystore fallback directory) still runs
/// and the device counts as not re-enrolled (fail closed).
pub(super) fn enforce_wipe_with(state_dir: &Path, store: Option<&dyn SecretStore>) -> bool {
    let Some(WipedFlag { device_id, erase }) = containment::wiped_flag(state_dir) else {
        return false;
    };
    let enrolled = store
        .and_then(|store| load_device_credential(store).ok().flatten())
        .map(|envelope| envelope.device_id);
    if let (Some(recorded), Some(enrolled)) = (&device_id, &enrolled) {
        if recorded != enrolled {
            return false;
        }
    }
    containment::request_wipe_exit();
    if erase {
        let fallback = ownmesh_identity::MemorySecretStore::default();
        let report = wipe_local_state(state_dir, store.unwrap_or(&fallback));
        tracing::error!(
            erased = report.erased.len(),
            failed = ?report.failed,
            "remote wipe: local state erased"
        );
    }
    true
}

/// The wipe tombstone the control plane sent this session, if any.
pub(super) fn take_wipe_tombstone(config: &AgentTransportConfig) -> Option<Tombstone> {
    config
        .edge
        .take_tombstone()
        .and_then(|value| Tombstone::wipe_for(&value, config.device_id.as_str()))
}

#[cfg(test)]
#[path = "agent_wipe_tests.rs"]
mod tests;
