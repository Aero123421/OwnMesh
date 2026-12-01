//! Agent edge resilience: calibrated control-plane clock, outbound proxy, and
//! extra CA roots for the Agent WebSocket (`ownmesh-net` adapters).
//!
//! The clock is fed from the WebSocket handshake `Date` header, an optional
//! `server_time_ms` in the challenge, and `pong.t` replies to Agent pings.
//! Envelope expiry is then checked against calibrated server time, so a host
//! clock that is minutes off neither rejects live work nor accepts stale work.

use ownmesh_config::OwnMeshConfig;
use ownmesh_domain::Timestamp;
use ownmesh_net::{CalibratedClock, ProxyConfig, ProxyEnv};
use serde_json::Value;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio_tungstenite::Connector;

#[derive(Debug, Default)]
struct ClockState {
    clock: CalibratedClock,
    ping_sent: Option<Instant>,
}

/// Per-transport edge state shared across reconnects.
#[derive(Debug, Default)]
pub(super) struct AgentEdge {
    clock: Mutex<ClockState>,
    proxy: Option<ProxyConfig>,
    tls: Option<Arc<rustls::ClientConfig>>,
    /// Last containment tombstone the control plane sent (a `control.wipe`
    /// payload or a 410 body), kept for the signed `/wipe-ack`.
    tombstone: Mutex<Option<Value>>,
}

impl AgentEdge {
    /// Resolve proxy (`[network].proxy_url` -> `HTTPS_PROXY` -> `ALL_PROXY`)
    /// and extra CA roots (`[network].ca_bundle_path` -> `OWNMESH_CA_BUNDLE`
    /// -> `SSL_CERT_FILE`). Any invalid setting disables the transport.
    pub(super) fn from_config(cfg: &OwnMeshConfig) -> Result<Self, String> {
        let proxy =
            ProxyConfig::resolve(cfg.network.proxy_url.as_deref(), &ProxyEnv::from_process())
                .map_err(|error| format!("{}: {error}", error.code()))?;
        let tls = tls_config(cfg)?;
        Ok(Self {
            clock: Mutex::default(),
            proxy,
            tls,
            tombstone: Mutex::default(),
        })
    }

    pub(super) fn proxy(&self) -> Option<&ProxyConfig> {
        self.proxy.as_ref()
    }

    /// Custom TLS connector when extra CA roots are configured; `None` keeps
    /// tungstenite's default native-root connector.
    pub(super) fn connector(&self) -> Option<Connector> {
        self.tls.clone().map(Connector::Rustls)
    }

    /// TLS config for plain HTTPS calls: the extra-root config when one is
    /// configured, otherwise the platform roots (same trust as the socket).
    pub(super) fn tls_client_config(&self) -> Result<Arc<rustls::ClientConfig>, String> {
        if let Some(tls) = &self.tls {
            return Ok(Arc::clone(tls));
        }
        let roots = ownmesh_net::tls::native_root_store_with_extra(
            Vec::new(),
            ownmesh_net::CaBundleSource::SslCertFile,
        )
        .map_err(|error| format!("{}: {error}", error.code()))?;
        client_config(roots).map(Arc::new)
    }

    pub(super) fn stash_tombstone(&self, tombstone: Option<&Value>) {
        if let Some(tombstone) = tombstone {
            *self
                .tombstone
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(tombstone.clone());
        }
    }

    pub(super) fn take_tombstone(&self) -> Option<Value> {
        self.tombstone
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn with_clock<T>(&self, apply: impl FnOnce(&mut ClockState) -> T) -> T {
        apply(&mut self.clock.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(super) fn observe_http_date(&self, date: &str, sent: Instant, received: Instant) {
        self.with_clock(|state| state.clock.observe_http_date(date, sent, received));
    }

    /// Calibrate from `payload.server_time_ms` of a reply to a frame sent at `sent`.
    pub(super) fn observe_server_time(&self, payload: &Value, sent: Instant) {
        if let Some(server_ms) = payload.get("server_time_ms").and_then(Value::as_u64) {
            self.with_clock(|state| {
                state
                    .clock
                    .observe_server_time(server_ms, sent, Instant::now())
            });
        }
    }

    pub(super) fn ping_sent(&self) {
        self.with_clock(|state| state.ping_sent = Some(Instant::now()));
    }

    /// Calibrate from `pong.t` (server ms) paired with the last Agent ping.
    pub(super) fn observe_pong(&self, payload: &Value) {
        let Some(server_ms) = payload.get("t").and_then(Value::as_u64) else {
            return;
        };
        self.with_clock(|state| {
            if let Some(sent) = state.ping_sent.take() {
                state
                    .clock
                    .observe_server_time(server_ms, sent, Instant::now());
            }
        });
    }

    /// Current control-plane time (host time corrected by measured skew).
    pub(super) fn now(&self) -> Timestamp {
        let skew_ms = self.with_clock(|state| state.clock.skew_ms());
        let host = Timestamp::now();
        let magnitude = Duration::from_millis(skew_ms.unsigned_abs());
        let adjusted = if skew_ms >= 0 {
            host.checked_add(magnitude)
        } else {
            host.checked_sub(magnitude)
        };
        adjusted.unwrap_or(host)
    }

    /// Expiry grace: 5 s once calibrated, 30 s before.
    pub(super) fn grace(&self) -> Duration {
        self.with_clock(|state| state.clock.grace())
    }
}

/// Extra-root TLS config, or `None` to keep tungstenite's native-root default.
fn tls_config(cfg: &OwnMeshConfig) -> Result<Option<Arc<rustls::ClientConfig>>, String> {
    let configured = cfg.network.ca_bundle_path.as_deref().map(Path::new);
    let Some((path, source)) =
        ownmesh_net::resolve_ca_bundle_path(configured, |name| std::env::var_os(name))
    else {
        return Ok(None);
    };
    let extra = match ownmesh_net::read_ca_bundle(&path) {
        Ok(extra) => extra,
        // SSL_CERT_FILE is system-wide: a stale value keeps the platform roots
        // instead of disabling the transport. OwnMesh settings fail closed.
        Err(error) if !source.is_strict() => {
            tracing::warn!(code = error.code(), %error, "SSL_CERT_FILE ignored");
            return Ok(None);
        }
        Err(error) => return Err(format!("{} ({source:?}): {error}", error.code())),
    };
    let roots = ownmesh_net::tls::native_root_store_with_extra(extra, source)
        .map_err(|error| format!("{}: {error}", error.code()))?;
    client_config(roots).map(|config| Some(Arc::new(config)))
}

fn client_config(roots: rustls::RootCertStore) -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS configuration: {error}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pong_calibrates_only_after_an_agent_ping() {
        let edge = AgentEdge::default();
        assert_eq!(edge.grace(), ownmesh_net::UNCALIBRATED_GRACE);
        let server_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        // Ten minutes ahead of the host: an unsolicited pong is ignored.
        let ahead = server_ms + 600_000;
        edge.observe_pong(&json!({ "t": ahead }));
        assert_eq!(edge.grace(), ownmesh_net::UNCALIBRATED_GRACE);
        edge.ping_sent();
        edge.observe_pong(&json!({ "t": ahead }));
        assert_eq!(edge.grace(), ownmesh_net::CALIBRATED_GRACE);
        let corrected = edge.now().date_time().unix_timestamp();
        let host = Timestamp::now().date_time().unix_timestamp();
        assert!((corrected - host - 600).abs() <= 2, "{corrected} vs {host}");
    }

    #[test]
    fn challenge_server_time_calibrates() {
        let edge = AgentEdge::default();
        edge.observe_server_time(&json!({ "nonce": "x" }), Instant::now());
        assert_eq!(edge.grace(), ownmesh_net::UNCALIBRATED_GRACE);
        edge.observe_server_time(
            &json!({ "server_time_ms": 1_795_996_800_000_u64 }),
            Instant::now(),
        );
        assert_eq!(edge.grace(), ownmesh_net::CALIBRATED_GRACE);
    }

    #[test]
    fn invalid_network_settings_fail_closed() {
        let mut cfg = OwnMeshConfig::default();
        cfg.network.ca_bundle_path = Some("/nonexistent/ownmesh-ca.pem".into());
        let error = AgentEdge::from_config(&cfg).unwrap_err();
        assert!(error.contains("OWNMESH_E_CA_BUNDLE"), "{error}");
    }
}
