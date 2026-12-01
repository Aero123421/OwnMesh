//! Bounded Agent WebSocket dialing and reconnect backoff.
//!
//! Split out of `agent_transport.rs`: DNS resolution, the RFC 8305 style
//! connect race, the whole-open timeout, and the jittered reconnect schedule
//! are one concern that the session protocol never needs to look inside.

use super::containment::Signal;
use super::edge::AgentEdge;
use super::AgentSocket;
use futures_util::stream::FuturesUnordered;
use futures_util::StreamExt;
use ring::rand::{SecureRandom, SystemRandom};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{lookup_host, TcpStream};
use tokio_tungstenite::client_async_tls_with_config;
use tokio_tungstenite::tungstenite::handshake::client::Request as ClientHttpRequest;
use tokio_tungstenite::tungstenite::http::header::DATE;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Error as WsError;

/// Bounded TCP+TLS+WebSocket connect budget. `HANDSHAKE_TIMEOUT` only guards
/// the post-connect handshake frames; without this bound a blackholed address
/// (for example an unreachable AAAA on a dual-stack host) parks the reconnect
/// loop in SYN-SENT forever (#140).
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// RFC 8305 style head start before the next candidate address joins the
/// connect race, so a working A record is tried while a blackholed AAAA is
/// still pending instead of after it.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(300);
/// Cap resolved candidate addresses so a hostile resolver cannot fan out work.
const MAX_CONNECT_ADDRESSES: usize = 16;
/// Reconnect delay ceiling. A long control-plane outage settles into one
/// attempt per (jittered) five minutes instead of a 30s retry storm.
pub(super) const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(300);
/// Whole-open budget for DNS + the TCP race + the TLS/WebSocket upgrade. The
/// TCP race keeps its own `CONNECT_TIMEOUT` deadline (one deadline shared by
/// every address, so the #140 fallback still runs), and the upgrade then gets
/// up to another 15s instead of hanging on a peer that accepts TCP but never
/// answers the handshake.
pub(super) const WEBSOCKET_OPEN_TIMEOUT: Duration =
    CONNECT_TIMEOUT.saturating_add(Duration::from_secs(15));

/// Tracks consecutive Agent connection failures. A session that completes the
/// authenticated ready handshake starts a fresh reconnect history, even if the
/// peer later closes the live socket.
#[derive(Default)]
pub(super) struct ReconnectBackoff {
    attempt: u32,
}

impl ReconnectBackoff {
    pub(super) fn reset_after_ready(&mut self) {
        self.attempt = 0;
    }

    fn next_cap(&mut self) -> Duration {
        // 2s, 4s, ... 256s, then the 300s ceiling; `attempt` <= 10 bounds the shift.
        self.attempt = self.attempt.saturating_add(1).min(10);
        Duration::from_secs(1_u64 << self.attempt).min(MAX_RECONNECT_DELAY)
    }

    pub(super) fn next_delay_from_sample(&mut self, sample: u64) -> Duration {
        let cap = self.next_cap();
        let cap_millis = u64::try_from(cap.as_millis()).unwrap_or(u64::MAX - 1);
        Duration::from_millis(sample % cap_millis.saturating_add(1))
    }

    /// Full jitter prevents a Cloudflare recovery from synchronizing every
    /// enrolled Agent on the same 2s/4s/8s reconnect boundaries.
    pub(super) fn next_delay(&mut self) -> Duration {
        let mut bytes = [0_u8; 8];
        let sample = if SystemRandom::new().fill(&mut bytes).is_ok() {
            u64::from_le_bytes(bytes)
        } else {
            // Entropy failure must not disable reconnect or create a hot loop.
            u64::MAX / 2
        };
        self.next_delay_from_sample(sample)
    }
}

pub(super) fn reconnect_failure_category(error: &str) -> &'static str {
    if error.contains("control plane rejected") || error.contains("unsupported device protocol") {
        "protocol_rejection"
    } else if error.contains("connect timed out") {
        "connect_timeout"
    } else if error.contains("socket closed")
        || error.contains("control plane closed")
        || error.contains("WebSocket stream ended")
        || error.contains("ConnectionClosed")
    {
        "peer_closed"
    } else {
        "transport_error"
    }
}

/// Interleave resolved addresses by family, RFC 8305 style: the first attempt
/// uses the family the resolver ranked first (usually IPv6), and candidates
/// alternate families afterwards while preserving relative order inside each
/// family. A blackholed AAAA therefore no longer blocks a working A record.
pub(super) fn order_connect_addresses(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut ordered = Vec::with_capacity(addrs.len());
    let mut prefer_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let mut v6 = addrs.iter().filter(|addr| addr.is_ipv6());
    let mut v4 = addrs.iter().filter(|addr| addr.is_ipv4());
    while ordered.len() < addrs.len() {
        let next = if prefer_v6 {
            v6.next().or_else(|| v4.next())
        } else {
            v4.next().or_else(|| v6.next())
        };
        match next {
            Some(addr) => ordered.push(*addr),
            None => break,
        }
        prefer_v6 = !prefer_v6;
    }
    ordered
}

pub(super) type DialFuture = Pin<Box<dyn Future<Output = std::io::Result<TcpStream>> + Send>>;
pub(super) type Dialer = Arc<dyn Fn(SocketAddr) -> DialFuture + Send + Sync>;

fn tcp_dialer() -> Dialer {
    Arc::new(|addr| Box::pin(TcpStream::connect(addr)) as DialFuture)
}

/// Dial every resolved address with a bounded, staggered race (RFC 8305
/// Happy Eyeballs): attempts start in interleaved family order, each later
/// candidate waits [`HAPPY_EYEBALLS_DELAY`] for its predecessors, and the
/// first established connection wins. The whole operation is bounded by
/// `timeout`, so neither a refused port nor a blackholed address can park a
/// reconnect forever.
pub(super) async fn dial_addresses_bounded(
    addrs: Vec<SocketAddr>,
    timeout: Duration,
    dial: Dialer,
) -> Result<(TcpStream, SocketAddr), String> {
    type Attempt = tokio::task::JoinHandle<(SocketAddr, std::io::Result<TcpStream>)>;
    if addrs.is_empty() {
        return Err("WebSocket host resolved to no addresses".into());
    }
    let timeout_error = format!("WebSocket connect timed out after {}s", timeout.as_secs());
    let exhausted_error = "WebSocket connect failed on every resolved address";
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    let mut attempts: FuturesUnordered<Attempt> = FuturesUnordered::new();
    let push_attempt = |attempts: &mut FuturesUnordered<Attempt>, addr: SocketAddr| {
        let dial = Arc::clone(&dial);
        attempts.push(tokio::spawn(async move {
            let result = dial(addr).await;
            (addr, result)
        }));
    };
    for (index, addr) in addrs.iter().copied().enumerate() {
        if index > 0 && !attempts.is_empty() {
            // Give earlier attempts their head start; leave early on success.
            let head_start = tokio::time::sleep(HAPPY_EYEBALLS_DELAY);
            tokio::pin!(head_start);
            let mut winner: Option<(SocketAddr, TcpStream)> = None;
            loop {
                tokio::select! {
                    biased;
                    () = &mut deadline => return Err(timeout_error),
                    () = &mut head_start => break,
                    settled = attempts.next(), if !attempts.is_empty() => match settled {
                        Some(Ok((addr, Ok(stream)))) => {
                            winner = Some((addr, stream));
                            break;
                        }
                        Some(_) => {}
                        None => break,
                    },
                }
            }
            if let Some((addr, stream)) = winner {
                return Ok((stream, addr));
            }
        }
        push_attempt(&mut attempts, addr);
    }
    // Phase 2: drain the remaining attempts, still bounded by the deadline.
    loop {
        if attempts.is_empty() {
            return Err(exhausted_error.into());
        }
        tokio::select! {
            biased;
            () = &mut deadline => return Err(timeout_error),
            settled = attempts.next() => match settled {
                Some(Ok((addr, Ok(stream)))) => return Ok((stream, addr)),
                Some(_) => {}
                None => return Err(exhausted_error.into()),
            },
        }
    }
}

/// Resolve the request URL and open the TLS WebSocket over a bounded,
/// family-interleaved TCP connect. This replaces `connect_async_with_config`,
/// which dials only the resolver's first answer and can hang forever when
/// that address blackholes (#140). `budget` bounds the whole open, so a peer
/// that accepts TCP but stalls the TLS/WebSocket upgrade cannot park the
/// reconnect loop either; production passes [`WEBSOCKET_OPEN_TIMEOUT`].
pub(super) async fn open_bounded_websocket(
    request: ClientHttpRequest,
    max_bytes: usize,
    label: &'static str,
    budget: Duration,
    edge: &AgentEdge,
) -> Result<AgentSocket, String> {
    let open = async move {
        let uri = request.uri();
        let host = uri
            .host()
            .ok_or_else(|| format!("{label}: URL has no host"))?
            .to_owned();
        let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
            Some("wss") => 443,
            _ => 80,
        });
        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(max_bytes))
            .max_frame_size(Some(max_bytes));
        let stream = dial_via_edge(&host, port, label, edge).await?;
        let sent = Instant::now();
        let (socket, response) =
            client_async_tls_with_config(request, stream, Some(ws_config), edge.connector())
                .await
                .map_err(|error| match &error {
                    WsError::Http(response) => {
                        let signal = Signal::from_http_status(response.status().as_u16());
                        if signal.is_some() {
                            // A 410 answer carries the signed tombstone (#374).
                            let body = response.body().as_deref().unwrap_or_default();
                            let gone = serde_json::from_slice::<serde_json::Value>(body).ok();
                            edge.stash_tombstone(gone.as_ref().and_then(|v| v.get("tombstone")));
                        }
                        signal.map_or_else(|| format!("{label}: {error}"), |s| s.error().to_owned())
                    }
                    _ => format!("{label}: {error}"),
                })?;
        if let Some(date) = response.headers().get(DATE).and_then(|v| v.to_str().ok()) {
            edge.observe_http_date(date, sent, Instant::now());
        }
        Ok(socket)
    };
    tokio::time::timeout(budget, open)
        .await
        .map_err(|_| format!("{label}: WebSocket connect timed out after {budget:?}"))?
}

/// Bounded TCP connect to `host:port`, through the configured proxy unless
/// `NO_PROXY` exempts the host (a 407 surfaces `OWNMESH_E_PROXY_AUTH`).
pub(super) async fn dial_via_edge(
    host: &str,
    port: u16,
    label: &str,
    edge: &AgentEdge,
) -> Result<TcpStream, String> {
    // URL hosts keep IPv6 brackets (`[::1]`); the resolver needs the bare literal.
    let host = unbracketed_host(host);
    let proxy = edge.proxy().filter(|proxy| !proxy.bypasses(host));
    let (dial_host, dial_port) = proxy.map_or((host, port), ownmesh_net::ProxyConfig::endpoint);
    let addrs: Vec<SocketAddr> = lookup_host((dial_host, dial_port))
        .await
        .map_err(|error| format!("{label}: DNS resolution failed: {error}"))?
        .take(MAX_CONNECT_ADDRESSES)
        .collect();
    let ordered = order_connect_addresses(&addrs);
    let (mut stream, _) = dial_addresses_bounded(ordered, CONNECT_TIMEOUT, tcp_dialer())
        .await
        .map_err(|error| format!("{label}: {error}"))?;
    // Match the nagle behavior of connect_async_with_config(.., disable_nagle=true).
    let _ = stream.set_nodelay(true);
    if let Some(proxy) = proxy {
        proxy
            .establish_tunnel(&mut stream, host, port)
            .await
            .map_err(|error| format!("{label}: {}: {error}", error.code()))?;
    }
    Ok(stream)
}

/// Strip the brackets URL syntax puts around an IPv6 literal (`[::1]` -> `::1`).
pub(super) fn unbracketed_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}
