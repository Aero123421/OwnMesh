//! Outbound proxy resolution and the HTTP `CONNECT` tunnel.
//!
//! Resolution order: explicit config, then `HTTPS_PROXY`, then `ALL_PROXY`
//! (upper- or lower-case). `NO_PROXY` excludes exact hosts, domain suffixes
//! (`example.com`, `.example.com`), IP literals, CIDR blocks, and `*`.
//! Only `http://` proxies are supported; any other scheme fails closed
//! instead of silently connecting direct.

use crate::error::NetError;
use base64::Engine as _;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;

/// Largest proxy response header block accepted for `CONNECT`.
const MAX_CONNECT_RESPONSE_BYTES: usize = 8 * 1024;

/// Proxy-related environment, captured once (testable without process env).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyEnv {
    /// `HTTPS_PROXY` / `https_proxy`.
    pub https_proxy: Option<String>,
    /// `ALL_PROXY` / `all_proxy`.
    pub all_proxy: Option<String>,
    /// `NO_PROXY` / `no_proxy`.
    pub no_proxy: Option<String>,
}

impl ProxyEnv {
    /// Read the current process environment (upper-case wins).
    #[must_use]
    pub fn from_process() -> Self {
        let read = |upper: &str, lower: &str| {
            std::env::var(upper)
                .ok()
                .or_else(|| std::env::var(lower).ok())
                .filter(|value| !value.trim().is_empty())
        };
        Self {
            https_proxy: read("HTTPS_PROXY", "https_proxy"),
            all_proxy: read("ALL_PROXY", "all_proxy"),
            no_proxy: read("NO_PROXY", "no_proxy"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum NoProxyRule {
    Everything,
    Domain(String),
    Ip(IpAddr),
    Cidr(IpAddr, u8),
}

/// A resolved HTTP proxy. `Debug` never prints credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    host: String,
    port: u16,
    authorization: Option<String>,
    no_proxy: Vec<NoProxyRule>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "authorization",
                &self.authorization.as_ref().map(|_| "<redacted>"),
            )
            .field("no_proxy_rules", &self.no_proxy.len())
            .finish()
    }
}

impl ProxyConfig {
    /// Resolve `explicit -> HTTPS_PROXY -> ALL_PROXY`; `Ok(None)` means direct.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::InvalidProxy`] for unparseable or unsupported URLs
    /// and malformed `NO_PROXY` CIDR entries.
    pub fn resolve(explicit: Option<&str>, env: &ProxyEnv) -> Result<Option<Self>, NetError> {
        let raw = explicit
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or(env.https_proxy.as_deref())
            .or(env.all_proxy.as_deref());
        let Some(raw) = raw else {
            return Ok(None);
        };
        let url = Url::parse(raw.trim())
            .map_err(|_| NetError::InvalidProxy("proxy URL does not parse".into()))?;
        if url.scheme() != "http" {
            return Err(NetError::InvalidProxy(format!(
                "unsupported proxy scheme '{}' (use http://)",
                url.scheme()
            )));
        }
        let host = url
            .host_str()
            .ok_or_else(|| NetError::InvalidProxy("proxy URL has no host".into()))?
            .trim_matches(['[', ']'])
            .to_owned();
        let authorization = if url.username().is_empty() {
            None
        } else {
            let decode = |text: &str| {
                percent_encoding::percent_decode_str(text)
                    .decode_utf8_lossy()
                    .into_owned()
            };
            let pair = format!(
                "{}:{}",
                decode(url.username()),
                decode(url.password().unwrap_or(""))
            );
            Some(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(pair)
            ))
        };
        let no_proxy = parse_no_proxy(env.no_proxy.as_deref().unwrap_or(""))?;
        Ok(Some(Self {
            host,
            port: url.port().unwrap_or(80),
            authorization,
            no_proxy,
        }))
    }

    /// Proxy `(host, port)` to dial.
    #[must_use]
    pub fn endpoint(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    /// `true` when `NO_PROXY` says `target_host` must be reached directly.
    #[must_use]
    pub fn bypasses(&self, target_host: &str) -> bool {
        let host = target_host
            .trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let ip = host.parse::<IpAddr>().ok();
        self.no_proxy.iter().any(|rule| match rule {
            NoProxyRule::Everything => true,
            NoProxyRule::Domain(domain) => host == *domain || host.ends_with(&format!(".{domain}")),
            NoProxyRule::Ip(rule_ip) => ip == Some(*rule_ip),
            NoProxyRule::Cidr(network, prefix) => {
                ip.is_some_and(|ip| cidr_contains(*network, *prefix, ip))
            }
        })
    }

    /// HTTP/1.1 `CONNECT` request for `target_host:target_port`.
    ///
    /// The returned text contains `Proxy-Authorization` when configured: send
    /// it, never log it.
    ///
    /// # Errors
    ///
    /// Returns [`NetError::InvalidProxy`] when the target is not a plain host
    /// name or IP literal (CRLF/header injection, userinfo, paths, brackets
    /// around a non-IPv6 host) or the port is `0`.
    pub fn connect_request(&self, target_host: &str, target_port: u16) -> Result<String, NetError> {
        let authority = connect_authority(target_host, target_port)?;
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(authorization) = &self.authorization {
            request.push_str("Proxy-Authorization: ");
            request.push_str(authorization);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        Ok(request)
    }

    /// Send `CONNECT` over an already-dialed proxy `stream` and wait for `200`.
    ///
    /// Reads only the response header block (bounded), leaving the tunnel
    /// positioned for the TLS handshake.
    ///
    /// # Errors
    ///
    /// [`NetError::InvalidProxy`] for an unsafe target (nothing is sent),
    /// [`NetError::ProxyAuthRequired`] on `407`, [`NetError::ProxyConnectFailed`]
    /// on any other non-2xx, [`NetError::Io`] on transport failures.
    pub async fn establish_tunnel<S>(
        &self,
        stream: &mut S,
        target_host: &str,
        target_port: u16,
    ) -> Result<(), NetError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let request = self.connect_request(target_host, target_port)?;
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|err| NetError::Io(format!("send CONNECT: {}", err.kind())))?;
        let mut header = Vec::with_capacity(256);
        let mut byte = [0_u8; 1];
        while !header.ends_with(b"\r\n\r\n") {
            if header.len() >= MAX_CONNECT_RESPONSE_BYTES {
                return Err(NetError::ProxyConnectFailed { status: 0 });
            }
            let read = stream
                .read(&mut byte)
                .await
                .map_err(|err| NetError::Io(format!("read CONNECT response: {}", err.kind())))?;
            if read == 0 {
                return Err(NetError::Io("proxy closed during CONNECT".into()));
            }
            header.push(byte[0]);
        }
        match parse_status(&header) {
            Some(status) if (200..300).contains(&status) => Ok(()),
            Some(407) => Err(NetError::ProxyAuthRequired),
            status => Err(NetError::ProxyConnectFailed {
                status: status.unwrap_or(0),
            }),
        }
    }
}

/// `host:port` / `[ipv6]:port` authority for `CONNECT`; never echoes the
/// rejected host (it may carry injected control characters).
fn connect_authority(target_host: &str, target_port: u16) -> Result<String, NetError> {
    let invalid = || NetError::InvalidProxy("unsafe CONNECT target".into());
    if target_port == 0 {
        return Err(invalid());
    }
    let bare = target_host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(target_host);
    let unsafe_byte = |b: u8| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'?' | b'#' | b'@' | b'[' | b']' | b'\\')
    };
    if bare.is_empty() || bare.bytes().any(unsafe_byte) {
        return Err(invalid());
    }
    if bare.contains(':') {
        let ip: Ipv6Addr = bare.parse().map_err(|_| invalid())?;
        return Ok(format!("[{ip}]:{target_port}"));
    }
    if bare.len() != target_host.len() {
        // Brackets are only valid around an IPv6 literal.
        return Err(invalid());
    }
    Ok(format!("{bare}:{target_port}"))
}

fn parse_status(header: &[u8]) -> Option<u16> {
    let line = header.split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?.trim_end();
    let mut parts = line.split(' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let status = parts.next()?;
    (status.len() == 3).then(|| status.parse().ok()).flatten()
}

fn parse_no_proxy(raw: &str) -> Result<Vec<NoProxyRule>, NetError> {
    let mut rules = Vec::new();
    for entry in raw
        .split([',', ' '])
        .map(str::trim)
        .filter(|e| !e.is_empty())
    {
        if entry == "*" {
            rules.push(NoProxyRule::Everything);
            continue;
        }
        if let Some((network, prefix)) = entry.split_once('/') {
            let network: IpAddr = network
                .parse()
                .map_err(|_| NetError::InvalidProxy(format!("invalid NO_PROXY CIDR '{entry}'")))?;
            let max = if network.is_ipv4() { 32 } else { 128 };
            let prefix = prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= max)
                .ok_or_else(|| {
                    NetError::InvalidProxy(format!("invalid NO_PROXY CIDR '{entry}'"))
                })?;
            rules.push(NoProxyRule::Cidr(network, prefix));
            continue;
        }
        let host = strip_no_proxy_port(entry);
        if let Ok(ip) = host.parse::<IpAddr>() {
            rules.push(NoProxyRule::Ip(ip));
            continue;
        }
        let domain = host
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .trim_end_matches('.');
        if !domain.is_empty() {
            rules.push(NoProxyRule::Domain(domain.to_ascii_lowercase()));
        }
    }
    Ok(rules)
}

/// Drop an optional `:port` (`NO_PROXY` matching is host-based): `[v6]:port`
/// and `[v6]` lose their brackets, `host:port` / `v4:port` lose the port, and
/// a bare IPv6 literal (several colons) is kept whole.
fn strip_no_proxy_port(entry: &str) -> &str {
    if let Some(rest) = entry.strip_prefix('[') {
        return rest.split_once(']').map_or(rest, |(host, _)| host);
    }
    match entry.split_once(':') {
        Some((host, port)) if !port.contains(':') => host,
        _ => entry,
    }
}

fn cidr_contains(network: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    let (network, ip, width) = match (network, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => (
            u128::from(u32::from(net)),
            u128::from(u32::from(ip)),
            32_u32,
        ),
        (IpAddr::V6(net), IpAddr::V6(ip)) => (u128::from(net), u128::from(ip), 128),
        _ => return false,
    };
    let shift = width - u32::from(prefix);
    if shift >= 128 {
        return true;
    }
    (network >> shift) == (ip >> shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(https: Option<&str>, all: Option<&str>, no: Option<&str>) -> ProxyEnv {
        ProxyEnv {
            https_proxy: https.map(str::to_owned),
            all_proxy: all.map(str::to_owned),
            no_proxy: no.map(str::to_owned),
        }
    }

    #[test]
    fn resolution_order_is_explicit_then_https_then_all() {
        let both = env(
            Some("http://https-proxy:3128"),
            Some("http://all-proxy:1080"),
            None,
        );
        let pick = |explicit| ProxyConfig::resolve(explicit, &both).unwrap().unwrap();
        assert_eq!(
            pick(Some("http://explicit:8080")).endpoint(),
            ("explicit", 8080)
        );
        assert_eq!(pick(None).endpoint(), ("https-proxy", 3128));
        let all_only = env(None, Some("http://all-proxy"), None);
        let resolved = ProxyConfig::resolve(None, &all_only).unwrap().unwrap();
        assert_eq!(resolved.endpoint(), ("all-proxy", 80));
        assert_eq!(ProxyConfig::resolve(None, &ProxyEnv::default()), Ok(None));
    }

    #[test]
    fn unsupported_or_broken_proxies_fail_closed() {
        for bad in ["socks5://proxy:1080", "https://proxy:443", "not a url"] {
            let err = ProxyConfig::resolve(Some(bad), &ProxyEnv::default()).unwrap_err();
            assert_eq!(err.code(), "OWNMESH_E_PROXY_CONFIG", "{bad}");
        }
        let bad_cidr = env(Some("http://p:1"), None, Some("10.0.0.0/33"));
        assert!(ProxyConfig::resolve(None, &bad_cidr).is_err());
    }

    #[test]
    fn no_proxy_matches_domains_ips_cidrs_and_wildcard() {
        let rules = "localhost,.corp.example,internal.test:8443,10.0.0.0/8,fd00::/8,192.168.1.5";
        let proxy = ProxyConfig::resolve(None, &env(Some("http://p:1"), None, Some(rules)))
            .unwrap()
            .unwrap();
        for direct in [
            "localhost",
            "api.corp.example",
            "corp.example",
            "internal.test",
            "10.20.30.40",
            "[fd00::1]",
            "192.168.1.5",
        ] {
            assert!(proxy.bypasses(direct), "{direct}");
        }
        for proxied in [
            "corp.example.evil",
            "github.com",
            "11.0.0.1",
            "192.168.1.6",
            "fe80::1",
        ] {
            assert!(!proxy.bypasses(proxied), "{proxied}");
        }
        let star = ProxyConfig::resolve(None, &env(Some("http://p:1"), None, Some("*")))
            .unwrap()
            .unwrap();
        assert!(star.bypasses("anything.example"));
    }

    #[test]
    fn credentials_go_to_connect_only_and_never_debug() {
        let proxy =
            ProxyConfig::resolve(Some("http://alice:s%40fe@proxy:3128"), &ProxyEnv::default())
                .unwrap()
                .unwrap();
        let debug = format!("{proxy:?}");
        assert!(
            !debug.contains("alice") && !debug.contains("s@fe"),
            "{debug}"
        );
        assert!(debug.contains("<redacted>"));
        let request = proxy.connect_request("cp.example", 443).unwrap();
        assert!(request.starts_with("CONNECT cp.example:443 HTTP/1.1\r\nHost: cp.example:443\r\n"));
        // base64("alice:s@fe")
        assert!(request.contains("Proxy-Authorization: Basic YWxpY2U6c0BmZQ==\r\n"));
        assert!(request.ends_with("\r\n\r\n"));
        for v6 in ["::1", "[::1]"] {
            let request = proxy.connect_request(v6, 443).unwrap();
            assert!(
                request.starts_with("CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n"),
                "{request}"
            );
        }
    }

    #[test]
    fn connect_targets_with_injection_or_bad_shape_are_refused() {
        let proxy = ProxyConfig::resolve(Some("http://proxy:3128"), &ProxyEnv::default())
            .unwrap()
            .unwrap();
        for host in [
            "cp.example\r\nX-Injected: 1",
            "cp.example\n",
            "cp.example\0",
            "cp.example\t",
            "cp example",
            "",
            "[]",
            "user@cp.example",
            "cp.example/path",
            "cp.example?q",
            "cp.example#frag",
            "[[::1]]",
            "[cp.example]",
            "[::1",
            "::1]",
            "a:b",
            "cp.example:443",
        ] {
            let error = proxy.connect_request(host, 443).unwrap_err();
            assert_eq!(error.code(), "OWNMESH_E_PROXY_CONFIG", "{host:?}");
            assert!(!error.to_string().contains('\n'), "{host:?}");
        }
        assert!(proxy.connect_request("cp.example", 0).is_err());
    }

    #[tokio::test]
    async fn unsafe_tunnel_target_sends_nothing() {
        let proxy = ProxyConfig::resolve(Some("http://proxy:3128"), &ProxyEnv::default())
            .unwrap()
            .unwrap();
        let (mut client, mut server) = tokio::io::duplex(4096);
        let result = proxy
            .establish_tunnel(&mut client, "cp.example\r\nX-Injected: 1", 443)
            .await;
        assert!(matches!(result, Err(NetError::InvalidProxy(_))));
        drop(client);
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty());
    }

    #[test]
    fn no_proxy_ports_are_stripped_and_empty_domains_dropped() {
        let rules = parse_no_proxy(
            "10.0.0.1:8080,[::1]:8080,[fd00::2],fe80::1,internal.test:8443,.,*.,:8080,*.corp.example",
        )
        .unwrap();
        let ip = |text: &str| NoProxyRule::Ip(text.parse().unwrap());
        assert_eq!(
            rules,
            [
                ip("10.0.0.1"),
                ip("::1"),
                ip("fd00::2"),
                ip("fe80::1"),
                NoProxyRule::Domain("internal.test".into()),
                NoProxyRule::Domain("corp.example".into()),
            ]
        );
    }

    async fn tunnel_with_response(response: &'static [u8]) -> Result<(), NetError> {
        let proxy = ProxyConfig::resolve(Some("http://proxy:3128"), &ProxyEnv::default())
            .unwrap()
            .unwrap();
        let (mut client, mut server) = tokio::io::duplex(4096);
        let serve = tokio::spawn(async move {
            let mut buf = vec![0_u8; 512];
            let read = server.read(&mut buf).await.unwrap();
            assert!(buf[..read].starts_with(b"CONNECT cp.example:443 HTTP/1.1\r\n"));
            server.write_all(response).await.unwrap();
            server
        });
        let result = proxy.establish_tunnel(&mut client, "cp.example", 443).await;
        drop(serve.await.unwrap());
        result
    }

    #[tokio::test]
    async fn tunnel_maps_200_407_and_errors() {
        assert_eq!(
            tunnel_with_response(b"HTTP/1.1 200 Connection established\r\n\r\n").await,
            Ok(())
        );
        let denied = tunnel_with_response(
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n",
        )
        .await
        .unwrap_err();
        assert_eq!(denied, NetError::ProxyAuthRequired);
        assert_eq!(denied.code(), "OWNMESH_E_PROXY_AUTH");
        assert_eq!(
            tunnel_with_response(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await,
            Err(NetError::ProxyConnectFailed { status: 502 })
        );
        assert_eq!(
            tunnel_with_response(b"SSH-2.0-nope\r\n\r\n").await,
            Err(NetError::ProxyConnectFailed { status: 0 })
        );
    }
}
