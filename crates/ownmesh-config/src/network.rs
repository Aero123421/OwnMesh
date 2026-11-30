//! Optional `[network]` section: outbound proxy and extra CA roots.
//!
//! Both fields are optional and default to unset, so configs written before
//! this section existed load unchanged. Proxy credentials are refused here:
//! `config.toml` is not a secret store, so authenticated proxies must be set
//! through `HTTPS_PROXY` / `ALL_PROXY` in the service environment instead.

use crate::error::{ConfigError, ConfigResult};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// `[network]` settings consumed by `ownmeshd` and the CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NetworkConfig {
    /// Explicit `http://host:port` proxy; overrides `HTTPS_PROXY` / `ALL_PROXY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    /// Absolute path to a PEM bundle of extra (enterprise) root CAs, added on
    /// top of the platform roots. Overrides `OWNMESH_CA_BUNDLE` / `SSL_CERT_FILE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle_path: Option<String>,
}

impl NetworkConfig {
    pub(crate) fn validate(&self) -> ConfigResult<()> {
        let invalid = |message: &str| ConfigError::Validation {
            message: format!("network.{message}"),
        };
        if let Some(raw) = &self.proxy_url {
            let url = url::Url::parse(raw).map_err(|_| invalid("proxy_url must be a URL"))?;
            if url.scheme() != "http" || url.host_str().is_none() {
                return Err(invalid("proxy_url must be http://host[:port]"));
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err(invalid(
                    "proxy_url must not embed credentials; set HTTPS_PROXY in the service environment",
                ));
            }
        }
        if let Some(path) = &self.ca_bundle_path {
            if path.chars().any(char::is_control) || !Path::new(path).is_absolute() {
                return Err(invalid("ca_bundle_path must be an absolute path"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::NetworkConfig;
    use crate::OwnMeshConfig;

    #[test]
    fn configs_without_network_section_still_load() {
        let cfg: OwnMeshConfig = toml::from_str("schema_version = 1\nlang = \"en-US\"\n").unwrap();
        assert_eq!(cfg.network, NetworkConfig::default());
        cfg.validate().unwrap();
    }

    #[test]
    fn network_section_round_trips_and_validates() {
        let absolute = if cfg!(windows) {
            r"C:\\corp\\root.pem"
        } else {
            "/etc/corp/root.pem"
        };
        let text = format!(
            "schema_version = 1\nlang = \"en-US\"\n[network]\nproxy_url = \"http://proxy.corp:3128\"\nca_bundle_path = \"{absolute}\"\n"
        );
        let cfg: OwnMeshConfig = toml::from_str(&text).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.network.proxy_url.as_deref(),
            Some("http://proxy.corp:3128")
        );
        let back: OwnMeshConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
        assert_eq!(back.network, cfg.network);
    }

    #[test]
    fn unsafe_network_values_are_rejected() {
        for (proxy, ca) in [
            (Some("socks5://proxy:1080"), None),
            (Some("http://user:pw@proxy:3128"), None),
            (Some("not a url"), None),
            (None, Some("relative/root.pem")),
        ] {
            let cfg = NetworkConfig {
                proxy_url: proxy.map(str::to_owned),
                ca_bundle_path: ca.map(str::to_owned),
            };
            assert!(cfg.validate().is_err(), "{proxy:?} {ca:?}");
        }
    }
}
