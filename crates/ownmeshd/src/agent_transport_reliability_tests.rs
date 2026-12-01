//! Reliability regressions for the Agent transport: reconnect backoff, the
//! bounded WebSocket open, replay-window bookkeeping, and remote-operation
//! state that must survive a reconnect (#348, #360, #332).

use super::dial::{
    dial_addresses_bounded, order_connect_addresses, DialFuture, Dialer, CONNECT_TIMEOUT,
    MAX_RECONNECT_DELAY,
};
use super::tests::{
    receive_test_envelope, sample_bound_cancel, tempdir, test_operation_request_raw,
};
use super::*;
use std::net::SocketAddr;
use tokio::net::TcpListener;

pub(super) fn test_config(dir: &Path, device: &DeviceId, issuer: &str) -> AgentTransportConfig {
    AgentTransportConfig {
        issuer: issuer.to_owned(),
        ws_url: agent_connect_url(issuer, device.as_str()).unwrap(),
        origin: issuer.to_owned(),
        device_id: device.clone(),
        credential: SecretString::new("dcred_reliability"),
        key: Arc::new(DeviceKeyPair::generate()),
        preflight_ephemerals: Arc::default(),
        orphan_completions: Arc::default(),
        orphan_notify: Arc::default(),
        workspace_registry_notify: None,
        remote_ops: Arc::default(),
        edge: Arc::default(),
        state_path: dir.join("transport.json"),
    }
}

pub(super) fn inbound_raw(
    device: &DeviceId,
    seq: u64,
    message_id: &str,
    message_type: &str,
) -> String {
    let envelope = Envelope {
        protocol: PROTOCOL_DEVICE_V1.into(),
        message_id: MessageId::parse(message_id).unwrap(),
        message_type: message_type.into(),
        device_id: device.clone(),
        correlation_id: None,
        seq,
        sent_at: Timestamp::now(),
        expires_at: None,
        payload: json!({}),
    };
    String::from_utf8(envelope.to_vec().unwrap()).unwrap()
}

#[tokio::test(start_paused = true)]
async fn reconnect_backoff_resets_after_authenticated_ready_session() {
    let mut backoff = ReconnectBackoff::default();

    // Two failures before the ready handshake retain exponential backoff.
    let first_delay = backoff.next_delay_from_sample(2_000);
    assert_eq!(first_delay, Duration::from_secs(2));
    paused_sleep_completes_after(first_delay).await;

    let second_delay = backoff.next_delay_from_sample(4_000);
    assert_eq!(second_delay, Duration::from_secs(4));
    paused_sleep_completes_after(second_delay).await;

    // A peer disconnect after an authenticated ready session is a new
    // reconnect history, so its delay returns to the existing base delay.
    backoff.reset_after_ready();
    let post_ready_delay = backoff.next_delay_from_sample(2_000);
    assert_eq!(post_ready_delay, Duration::from_secs(2));
    paused_sleep_completes_after(post_ready_delay).await;
}

#[test]
fn reconnect_backoff_applies_full_jitter_inside_each_cap() {
    let mut minimum = ReconnectBackoff::default();
    assert_eq!(minimum.next_delay_from_sample(0), Duration::ZERO);

    let mut middle = ReconnectBackoff::default();
    assert_eq!(middle.next_delay_from_sample(1_000), Duration::from_secs(1));

    let mut maximum = ReconnectBackoff::default();
    assert_eq!(
        maximum.next_delay_from_sample(2_000),
        Duration::from_secs(2)
    );
}

/// #360: consecutive failures double the jitter cap until it reaches the
/// five-minute ceiling, and stay there instead of overflowing.
#[test]
fn reconnect_backoff_cap_doubles_up_to_five_minutes() {
    let mut backoff = ReconnectBackoff::default();
    let expected_caps = [2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300, 300];
    for cap_secs in expected_caps {
        // A sample equal to the cap lands exactly on it only when the cap is
        // at least that large (full jitter is `sample % (cap + 1)`).
        let cap = Duration::from_secs(cap_secs);
        let sample = u64::try_from(cap.as_millis()).unwrap();
        assert_eq!(backoff.next_delay_from_sample(sample), cap);
    }
    assert_eq!(MAX_RECONNECT_DELAY, Duration::from_secs(300));
    // One past the ceiling wraps to zero, so the cap is exactly 300s.
    assert_eq!(backoff.next_delay_from_sample(300_001), Duration::ZERO);
    // Full jitter still reaches zero at the ceiling.
    assert_eq!(backoff.next_delay_from_sample(0), Duration::ZERO);
}

async fn paused_sleep_completes_after(delay: Duration) {
    let (complete_tx, mut complete_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        tokio::time::sleep(delay).await;
        let _ = complete_tx.send(());
    });
    tokio::task::yield_now().await;
    assert!(matches!(
        complete_rx.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    ));
    tokio::time::advance(delay).await;
    complete_rx.await.unwrap();
}

#[test]
fn order_connect_addresses_interleaves_families_keeping_resolver_order() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let v4 = |last: u8| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), 443);
    let v6 = |last: u16| {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, last)),
            443,
        )
    };
    // Resolver ranked IPv6 first: the dial order alternates families.
    let ordered = order_connect_addresses(&[v6(1), v6(2), v4(1), v4(2)]);
    assert_eq!(ordered, vec![v6(1), v4(1), v6(2), v4(2)]);
    // Resolver ranked IPv4 first keeps that preference.
    let ordered = order_connect_addresses(&[v4(1), v6(1), v4(2)]);
    assert_eq!(ordered, vec![v4(1), v6(1), v4(2)]);
    // Single-family lists are untouched.
    assert_eq!(order_connect_addresses(&[v4(3), v4(4)]), vec![v4(3), v4(4)]);
    // Exhausting one family falls back to the other without reordering.
    let ordered = order_connect_addresses(&[v6(1), v4(1), v4(2)]);
    assert_eq!(ordered, vec![v6(1), v4(1), v4(2)]);
}

#[test]
fn reconnect_failure_category_classifies_connect_timeout() {
    assert_eq!(
        reconnect_failure_category(
            "WebSocket connect failed: WebSocket connect timed out after 15s"
        ),
        "connect_timeout"
    );
    assert_eq!(
        reconnect_failure_category(
            "WebSocket connect failed: DNS resolution failed: failed to lookup"
        ),
        "transport_error"
    );
    assert_eq!(
        reconnect_failure_category("WebSocket connect failed on every resolved address"),
        "transport_error"
    );
}

/// Dial stub: the blackhole port hangs forever (a SYN with no reply); any
/// other port performs a real loopback connect.
fn test_dial(blackhole_port: u16) -> Dialer {
    Arc::new(move |addr| {
        if addr.port() == blackhole_port {
            Box::pin(std::future::pending()) as DialFuture
        } else {
            Box::pin(TcpStream::connect(addr))
        }
    })
}

#[tokio::test]
async fn dial_abandons_blackholed_first_address_for_working_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let working = listener.local_addr().unwrap();
    // The first candidate never completes; the second is a live loopback.
    let addrs = vec![
        SocketAddr::from(([127, 0, 0, 1], working.port() + 1)),
        working,
    ];
    let attempt = dial_addresses_bounded(addrs, CONNECT_TIMEOUT, test_dial(working.port() + 1));
    // Real wall-clock time: the fallback must win after the Happy
    // Eyeballs head start, well inside the connect budget.
    let (stream, addr) = tokio::time::timeout(Duration::from_secs(10), attempt)
        .await
        .expect("fallback connect must resolve after the head start")
        .unwrap();
    assert_eq!(addr, working);
    drop(stream);
}

#[tokio::test(start_paused = true)]
async fn dial_times_out_when_every_candidate_hangs_forever() {
    let addrs = vec![
        SocketAddr::from(([127, 0, 0, 1], 1)),
        SocketAddr::from(([127, 0, 0, 1], 2)),
    ];
    // Every candidate hangs; only the bounded deadline can end the dial.
    let dial: Dialer = Arc::new(|_addr| Box::pin(std::future::pending()) as DialFuture);
    let outcome = tokio::time::timeout(
        Duration::from_secs(60),
        dial_addresses_bounded(addrs, CONNECT_TIMEOUT, dial),
    )
    .await;
    match outcome {
        // The paused clock auto-advances to the dial deadline.
        Ok(Err(error)) => {
            assert!(error.contains("timed out"), "unexpected error: {error}");
            assert_eq!(reconnect_failure_category(&error), "connect_timeout");
        }
        Ok(Ok((_, addr))) => panic!("unexpected connect success to {addr}"),
        Err(error) => panic!("watchdog elapsed before the bounded dial deadline: {error}"),
    }
}

/// #348: an idle control-plane `pong` advances the in-memory replay window
/// without an fsync; the next real frame persists the advanced cursor.
#[test]
fn idle_pong_advances_replay_window_without_persisting_state() {
    let dir = tempdir().unwrap();
    let device = DeviceId::parse("dev_pong").unwrap();
    let config = test_config(dir.path(), &device, "http://127.0.0.1:1");
    let mut state = AgentTransportState::fresh(&config.issuer, &device);

    let pong = inbound_raw(&device, 1, "msg_pong", "pong");
    assert!(matches!(
        parse_and_record_inbound(&pong, &config, &mut state).unwrap(),
        InboundFrame::New { .. }
    ));
    assert!(!config.state_path.exists(), "pong must not write state");
    assert_eq!(state.last_server_seq, 1);
    assert!(matches!(
        parse_and_record_inbound(&pong, &config, &mut state).unwrap(),
        InboundFrame::Duplicate(_)
    ));

    let ack = inbound_raw(&device, 2, "msg_ack", "workspace.registry.ack");
    parse_and_record_inbound(&ack, &config, &mut state).unwrap();
    let persisted = AgentTransportState::load(&config.state_path, &config.issuer, &device).unwrap();
    assert_eq!(persisted.last_server_seq, 2);
    assert!(persisted.has_seen_message("msg_pong"));
    assert!(persisted.has_seen_message("msg_ack"));
}

/// #348: the replay index stays exact across eviction, a save/load cycle,
/// and a state file that carries a duplicate id; the file keeps its shape.
#[test]
fn seen_message_index_matches_the_bounded_window_across_reload() {
    let dir = tempdir().unwrap();
    let device = DeviceId::parse("dev_seen").unwrap();
    let path = dir.path().join("transport.json");
    let mut state = AgentTransportState::fresh("http://127.0.0.1:1", &device);
    for index in 0..=MAX_REPLAY_ENTRIES {
        state.remember_message(format!("msg_{index}"));
    }
    let newest = format!("msg_{MAX_REPLAY_ENTRIES}");
    assert!(
        !state.has_seen_message("msg_0"),
        "evicted id must be forgotten"
    );
    assert!(state.has_seen_message("msg_1"));
    assert!(state.has_seen_message(&newest));

    state.save(&path).unwrap();
    let file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        file["seen_message_ids"].as_array().unwrap().len(),
        MAX_REPLAY_ENTRIES
    );
    assert!(file.get("seen_message_index").is_none());
    let mut loaded = AgentTransportState::load(&path, "http://127.0.0.1:1", &device).unwrap();
    assert!(!loaded.has_seen_message("msg_0"));
    assert!(loaded.has_seen_message("msg_1"));
    loaded.remember_message("msg_next".into());
    assert!(
        !loaded.has_seen_message("msg_1"),
        "reloaded index must evict too"
    );
    assert!(loaded.has_seen_message(&newest));

    let mut fresh = AgentTransportState::fresh("http://127.0.0.1:1", &device);
    fresh.seen_message_ids = VecDeque::from(["msg_dup".to_owned(), "msg_dup".to_owned()]);
    fresh.save(&path).unwrap();
    let mut deduped = AgentTransportState::load(&path, "http://127.0.0.1:1", &device).unwrap();
    assert_eq!(deduped.seen_message_ids.len(), 1);
    for index in 0..MAX_REPLAY_ENTRIES {
        deduped.remember_message(format!("msg_fill_{index}"));
    }
    assert!(!deduped.has_seen_message("msg_dup"));
    assert_eq!(deduped.seen_message_ids.len(), MAX_REPLAY_ENTRIES);
}

/// #360: a peer that accepts TCP but never answers the WebSocket upgrade
/// is bounded by the whole-open budget and classified as a connect timeout.
#[tokio::test]
async fn websocket_open_times_out_when_peer_stalls_the_upgrade() {
    assert!(
        WEBSOCKET_OPEN_TIMEOUT > CONNECT_TIMEOUT,
        "the TCP race must fit inside the open budget"
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let stall = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
        drop(stream);
    });
    let request = format!("ws://{address}/agent/connect")
        .into_client_request()
        .unwrap();
    let edge = super::edge::AgentEdge::default();
    let open = open_bounded_websocket(
        request,
        1024,
        "test connect",
        Duration::from_millis(300),
        &edge,
    );
    let outcome = tokio::time::timeout(Duration::from_secs(10), open)
        .await
        .expect("the open budget must end a stalled upgrade");
    let Err(error) = outcome else {
        panic!("a stalled upgrade must not connect");
    };
    assert!(
        error.contains("connect timed out"),
        "unexpected error: {error}"
    );
    assert_eq!(reconnect_failure_category(&error), "connect_timeout");
    stall.abort();
}

/// #332: remote-op state left by a previous session survives the reconnect.
/// A redelivered running op is skipped (no backpressure failure, no cancel
/// of the live run), the cap is still full for fresh work, and a cancel in
/// the new session reaches the op the earlier session registered.
#[tokio::test]
async fn reconnect_keeps_running_ops_cancellable_and_the_dispatch_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let dir = tempdir().unwrap();
    let device = DeviceId::parse("dev_remote_ops").unwrap();
    let config = test_config(dir.path(), &device, &format!("http://{address}"));
    let runtime_dir = tempdir().unwrap();
    let runtime = Arc::new(Mutex::new(
        DaemonRuntime::open(&OwnMeshPaths::for_base(runtime_dir.path())).unwrap(),
    ));

    // What the earlier session left behind: one live run holding its cancel
    // handle, and every dispatch permit taken by detached work.
    let ops = &config.remote_ops;
    let live_cancel = ops
        .cancel
        .register("op_bind_test", OnShutdown::Cancel)
        .await;
    ops.dispatching
        .lock()
        .await
        .insert("op_bind_test".to_owned());
    let permits = u32::try_from(MAX_IN_FLIGHT_REMOTE_OPS).unwrap();
    let held = Arc::clone(&ops.in_flight)
        .try_acquire_many_owned(permits)
        .unwrap();

    let server_device = device.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let expires = Timestamp::now()
            .checked_add(Duration::from_secs(60))
            .unwrap();
        for (seq, message_id, operation_id) in [
            (1, "msg_redelivered", "op_bind_test"),
            (2, "msg_fresh", "op_fresh"),
        ] {
            let raw =
                test_operation_request_raw(&server_device, seq, message_id, operation_id, expires);
            socket.send(Message::Text(raw.into())).await.unwrap();
        }
        let (cancel, cancel_expires) =
            sample_bound_cancel(server_device.as_str(), "op_bind_test", 120);
        let raw = json!({
            "protocol": PROTOCOL_DEVICE_V1,
            "message_id": "msg_cancel",
            "type": "operation.request",
            "device_id": server_device.as_str(),
            "correlation_id": cancel.operation_id,
            "seq": 3,
            "sent_at": Timestamp::now(),
            "expires_at": Timestamp::parse(&cancel_expires).unwrap(),
            "payload": cancel,
        });
        socket
            .send(Message::Text(raw.to_string().into()))
            .await
            .unwrap();

        // Replies arrive in frame order; the redelivery must produce none.
        let fresh = receive_test_envelope(&mut socket).await;
        assert_eq!(fresh.correlation_id.as_deref(), Some("op_fresh"));
        assert_eq!(
            fresh.payload["error"]["code"],
            "OWNMESH_E_AGENT_BACKPRESSURE"
        );
        let cancelled = receive_test_envelope(&mut socket).await;
        assert_eq!(cancelled.correlation_id.as_deref(), Some("op_cancel_bind"));
        assert_eq!(cancelled.payload["result"]["signal_delivered"], true);
        socket.send(Message::Close(None)).await.unwrap();
    });

    let mut state = AgentTransportState::fresh(&config.issuer, &device);
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let (mut socket, _) = tokio_tungstenite::connect_async(config.ws_url.as_str())
        .await
        .unwrap();
    let session = live_loop(
        &mut socket,
        &config,
        Some(&runtime),
        &mut state,
        &mut shutdown_rx,
        false,
    );
    assert!(session.await.is_err(), "peer close ends the session");
    drop(shutdown_tx);
    server.await.unwrap();
    assert!(
        *live_cancel.borrow(),
        "cancel must reach the earlier session's op"
    );
    drop(held);
}

/// #332: daemon shutdown cancels detached remote ops that outlived their
/// session instead of leaving their process trees running. A transfer
/// session is not signalled: its signal is an authoritative Room cancel that
/// would delete the durable `.part` a restart must resume from.
#[tokio::test]
async fn shutdown_cancels_process_ops_but_abandons_transfer_sessions() {
    let dir = tempdir().unwrap();
    let device = DeviceId::parse("dev_shutdown").unwrap();
    let config = test_config(dir.path(), &device, "http://127.0.0.1:1");
    let detached = config
        .remote_ops
        .cancel
        .register("op_detached", OnShutdown::for_capability("command.run"))
        .await;
    let transfer = config
        .remote_ops
        .cancel
        .register("op_transfer", OnShutdown::for_capability("transfer.start"))
        .await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let transport = tokio::spawn(run(config, None, shutdown_rx, None));
    shutdown_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), transport)
        .await
        .expect("run must stop on shutdown")
        .unwrap();
    assert!(*detached.borrow(), "shutdown must cancel detached ops");
    assert!(
        !*transfer.borrow(),
        "shutdown must not turn a transfer restart into a Room cancel"
    );
}

/// Containment keeps the daemon alive, so it must stop transfer sessions too.
#[tokio::test]
async fn containment_cancels_transfer_sessions() {
    let registry = CancelRegistry::default();
    let command = registry
        .register("op_command", OnShutdown::for_capability("command.run"))
        .await;
    let transfer = registry
        .register("op_transfer", OnShutdown::for_capability("transfer.start"))
        .await;
    registry.cancel_all().await;
    assert!(*command.borrow());
    assert!(
        *transfer.borrow(),
        "containment must cancel transfer sessions"
    );
}
