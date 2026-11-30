//! Webhook endpoint policy and keychain storage for `ownmesh notify`.
//!
//! Webhook URLs are credentials (many embed a token in the path), so they
//! live in the OS keychain as one `{id: url}` map under
//! [`SecretPurpose::NotifyWebhookTargets`]. A URL must be `https://` to a
//! public host: loopback, private, link-local, and other non-global IP
//! literals, plus `localhost`, `*.localhost`, `*.local`, `*.internal`, and
//! single-label names are refused. Only literals and names are checked here; a
//! public name that resolves to a private address is not caught.

use crate::output::CliError;
use ownmesh_domain::ExitCode;
use ownmesh_identity::{SecretBytes, SecretPurpose, SecretStore};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use url::Host;

const MAX_WEBHOOK_URL_BYTES: usize = 2048;
/// Internal-only DNS suffixes (checked after lowercasing and trailing-dot strip).
const INTERNAL_SUFFIXES: [&str; 3] = [".localhost", ".local", ".internal"];

/// Validate a webhook endpoint: `https://` to a public host, with no userinfo,
/// fragment, whitespace, or control characters. Returns the normalized URL.
pub(crate) fn validate_webhook_url(raw: &str) -> Result<String, CliError> {
    let reject = |why: &str| CliError::usage(format!("invalid webhook URL: {why}"));
    if raw.is_empty() || raw.len() > MAX_WEBHOOK_URL_BYTES {
        return Err(reject("empty or too long"));
    }
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(reject("contains whitespace or control characters"));
    }
    let url = url::Url::parse(raw).map_err(|_| reject("not a URL"))?;
    if url.scheme() != "https" {
        return Err(reject("must be https:// with a host"));
    }
    let Some(host) = url.host() else {
        return Err(reject("must be https:// with a host"));
    };
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(reject("must not carry userinfo or a fragment"));
    }
    let public = match host {
        Host::Domain(name) => domain_is_public(name),
        Host::Ipv4(ip) => ipv4_is_public(ip),
        Host::Ipv6(ip) => ipv6_is_public(ip),
    };
    if !public {
        return Err(reject(
            "host must be public (no localhost, private, link-local, or internal names)",
        ));
    }
    Ok(url.into())
}

fn domain_is_public(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name.contains('.')
        && !INTERNAL_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

fn ipv4_is_public(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let non_global = a == 0 // 0.0.0.0/8 "this network", includes unspecified
        || ip.is_private() // 10/8, 172.16/12, 192.168/16
        || ip.is_loopback() // 127/8
        || ip.is_link_local() // 169.254/16
        || (a == 100 && (64..128).contains(&b)) // 100.64/10 CGNAT
        || (a == 192 && b == 0 && c == 0) // 192.0.0/24 IETF protocol assignments
        || (a == 198 && (b & 0xfe) == 18) // 198.18/15 benchmarking
        || ip.is_documentation()
        || ip.is_multicast() // 224/4
        || a >= 240; // 240/4 reserved, including broadcast
    !non_global
}

fn ipv6_is_public(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let non_global = s[..6] == [0; 6] // ::/96: unspecified, loopback, IPv4-compatible
        || (s[..5] == [0; 5] && s[5] == 0xffff) // ::ffff:0:0/96 IPv4-mapped
        || (s[..4] == [0; 4] && s[4] == 0xffff && s[5] == 0) // ::ffff:0:0:0/96 IPv4-translated
        || s[..4] == [0x100, 0, 0, 0] // 100::/64 discard
        || (s[0] == 0x64 && s[1] == 0xff9b) // 64:ff9b::/32 NAT64 prefixes
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || ip.is_multicast(); // ff00::/8
    !non_global
}

fn keychain_error(err: &dyn std::fmt::Display) -> CliError {
    CliError::exit(ExitCode::Internal, format!("keychain error: {err}"))
}

fn parse_webhooks(raw: Option<&SecretBytes>) -> Result<BTreeMap<String, String>, CliError> {
    raw.map_or_else(
        || Ok(BTreeMap::new()),
        |bytes| serde_json::from_slice(bytes.expose()).map_err(|err| keychain_error(&err)),
    )
}

/// The stored `{id: url}` webhook map (empty when nothing is stored).
pub(crate) fn load_webhooks(store: &dyn SecretStore) -> Result<BTreeMap<String, String>, CliError> {
    let raw = store
        .load(SecretPurpose::NotifyWebhookTargets)
        .map_err(|err| keychain_error(&err))?;
    parse_webhooks(raw.as_ref())
}

/// Replace the stored webhook map with `hooks`.
pub(crate) fn save_webhooks(
    store: &dyn SecretStore,
    hooks: &BTreeMap<String, String>,
) -> Result<(), CliError> {
    let raw = serde_json::to_vec(hooks)
        .map_err(|err| CliError::exit(ExitCode::Internal, err.to_string()))?;
    store
        .store(SecretPurpose::NotifyWebhookTargets, &SecretBytes::new(raw))
        .map_err(|err| keychain_error(&err))
}

/// A webhook URL waiting to be written once the config change is known valid.
#[derive(Debug)]
pub(crate) struct PendingWebhook {
    pub id: String,
    pub url: String,
}

/// Add `hook` to the keychain map, then run `persist` (the config save).
///
/// If `persist` fails, the keychain is restored to exactly its previous
/// contents so no orphaned webhook secret is left behind.
pub(crate) fn store_then_persist(
    store: &dyn SecretStore,
    hook: PendingWebhook,
    persist: impl FnOnce() -> Result<(), CliError>,
) -> Result<(), CliError> {
    let purpose = SecretPurpose::NotifyWebhookTargets;
    let previous = store.load(purpose).map_err(|err| keychain_error(&err))?;
    let mut hooks = parse_webhooks(previous.as_ref())?;
    hooks.insert(hook.id, hook.url);
    save_webhooks(store, &hooks)?;
    let Err(err) = persist() else {
        return Ok(());
    };
    let restored = match &previous {
        Some(bytes) => store.store(purpose, bytes),
        None => store.delete(purpose),
    };
    Err(match restored {
        Ok(()) => err,
        Err(restore) => err.hint(format!(
            "keychain rollback also failed ({restore}); run `ownmesh notify list` and remove stale webhooks"
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_identity::MemorySecretStore;

    #[test]
    fn webhook_urls_must_be_https_without_userinfo() {
        assert!(validate_webhook_url("https://hooks.example.test/T0/B1/secret").is_ok());
        assert!(validate_webhook_url("https://8.8.8.8/hook").is_ok());
        assert!(validate_webhook_url("https://[2606:4700::1111]/hook").is_ok());
        for bad in [
            "http://hooks.example.test/x",
            "https://user:pw@hooks.example.test/x",
            "https://hooks.example.test/x#frag",
            "https://hooks.example.test/x y",
            "https://hooks.example.test/\r\nx",
            "ftp://hooks.example.test/",
            "",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn internal_hostnames_are_rejected() {
        for bad in [
            "https://localhost/x",
            "https://LOCALHOST./x",
            "https://api.localhost/x",
            "https://printer.local/x",
            "https://PRINTER.LOCAL./x",
            "https://metadata.google.internal/x",
            "https://intranet/x",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "{bad:?}");
        }
        assert!(validate_webhook_url("https://local.example.test/x").is_ok());
        assert!(validate_webhook_url("https://internal.example.test/x").is_ok());
    }

    #[test]
    fn non_global_ipv4_literals_are_rejected() {
        for bad in [
            "https://127.0.0.1/x",
            "https://127.1/x",
            "https://2130706433/x",
            "https://0x7f.1/x",
            "https://10.0.0.1/x",
            "https://172.16.0.1/x",
            "https://172.31.255.255/x",
            "https://192.168.1.1/x",
            "https://169.254.169.254/x",
            "https://100.64.0.1/x",
            "https://100.127.255.255/x",
            "https://0.0.0.0/x",
            "https://0.1.2.3/x",
            "https://224.0.0.1/x",
            "https://239.255.255.250/x",
            "https://255.255.255.255/x",
            "https://192.0.0.8/x",
            "https://198.18.0.1/x",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "{bad:?}");
        }
        for ok in [
            "https://172.32.0.1/x",
            "https://100.128.0.1/x",
            "https://1.1.1.1/x",
        ] {
            assert!(validate_webhook_url(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn non_global_ipv6_literals_are_rejected() {
        for bad in [
            "https://[::1]/x",
            "https://[::]/x",
            "https://[fe80::1]/x",
            "https://[febf::1]/x",
            "https://[fc00::1]/x",
            "https://[fd12:3456::1]/x",
            "https://[fec0::1]/x",
            "https://[ff02::1]/x",
            "https://[100::1]/x",
            "https://[::ffff:10.0.0.1]/x",
            "https://[::ffff:8.8.8.8]/x",
            "https://[::ffff:0:127.0.0.1]/x",
            "https://[::127.0.0.1]/x",
            "https://[64:ff9b::10.0.0.1]/x",
            "https://[2001:db8::1]/x",
        ] {
            assert!(validate_webhook_url(bad).is_err(), "{bad:?}");
        }
    }

    fn hooks_in(store: &MemorySecretStore) -> Option<BTreeMap<String, String>> {
        store
            .load(SecretPurpose::NotifyWebhookTargets)
            .unwrap()
            .map(|bytes| serde_json::from_slice(bytes.expose()).unwrap())
    }

    fn pending(id: &str) -> PendingWebhook {
        PendingWebhook {
            id: id.into(),
            url: format!("https://hooks.example.test/{id}"),
        }
    }

    #[test]
    fn failed_config_save_restores_the_previous_keychain_map() {
        let store = MemorySecretStore::default();
        let failing = || Err(CliError::exit(ExitCode::Internal, "disk full"));

        assert!(store_then_persist(&store, pending("ops"), failing).is_err());
        assert_eq!(hooks_in(&store), None, "empty keychain stays empty");

        store_then_persist(&store, pending("ops"), || Ok(())).unwrap();
        let before = hooks_in(&store).unwrap();
        assert_eq!(before.len(), 1);
        assert!(store_then_persist(&store, pending("oncall"), failing).is_err());
        assert_eq!(hooks_in(&store).unwrap(), before, "prior map restored");
    }
}
