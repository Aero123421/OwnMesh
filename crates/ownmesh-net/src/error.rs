//! Structured edge-network errors with stable `OWNMESH_E_*` codes.

use thiserror::Error;

/// Edge-network failures. Messages never contain proxy credentials.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetError {
    /// The proxy answered `407 Proxy Authentication Required`.
    #[error("proxy authentication required (HTTP 407)")]
    ProxyAuthRequired,
    /// The proxy refused or failed the `CONNECT` tunnel.
    #[error("proxy CONNECT failed with HTTP {status}")]
    ProxyConnectFailed {
        /// HTTP status returned by the proxy (0 when unparseable).
        status: u16,
    },
    /// Proxy URL or `NO_PROXY` entry is invalid.
    #[error("invalid proxy configuration: {0}")]
    InvalidProxy(String),
    /// CA bundle missing, unreadable, empty, or malformed.
    #[error("invalid CA bundle: {0}")]
    CaBundle(String),
    /// Transport IO failure.
    #[error("network io: {0}")]
    Io(String),
}

impl NetError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ProxyAuthRequired => "OWNMESH_E_PROXY_AUTH",
            Self::ProxyConnectFailed { .. } => "OWNMESH_E_PROXY_CONNECT",
            Self::InvalidProxy(_) => "OWNMESH_E_PROXY_CONFIG",
            Self::CaBundle(_) => "OWNMESH_E_CA_BUNDLE",
            Self::Io(_) => "OWNMESH_E_NETWORK",
        }
    }
}
