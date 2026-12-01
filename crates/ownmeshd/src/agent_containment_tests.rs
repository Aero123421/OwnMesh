//! Transport-level containment regressions: `4403`, `4008`, HTTP `410`, and
//! `control.wipe` / `control.revoke` / `control.lockdown` end the Agent session
//! with zero reconnect attempts, persist their flag, and report the required
//! exit — including out-of-band `seq: 0` frames and frames sent mid-handshake.

use super::containment::Signal;
use super::reliability_tests::{inbound_raw, test_config};
use super::tests::tempdir;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;

#[derive(Clone, Copy)]
enum Peer {
    Gone,
    Close(u16),
    /// Send an out-of-band `seq: 0` frame of this type instead of `challenge`.
    Frame(&'static str),
}

const CONTROL_FRAMES: [(&str, Signal); 3] = [
    ("control.wipe", Signal::WipeFrame),
    ("control.revoke", Signal::RevokeFrame),
    ("control.lockdown", Signal::LockdownFrame),
];

/// Serve every connection with `peer` and count connection attempts.
async fn containing_peer(peer: Peer) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            match peer {
                Peer::Gone => {
                    let mut request = [0_u8; 4096];
                    let _ = stream.read(&mut request).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
                Peer::Close(code) => {
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        continue;
                    };
                    let frame = CloseFrame {
                        code: CloseCode::from(code),
                        reason: "".into(),
                    };
                    let _ = socket.close(Some(frame)).await;
                }
                Peer::Frame(frame_type) => {
                    let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await else {
                        continue;
                    };
                    let device = DeviceId::parse("dev_contained").unwrap();
                    let raw = inbound_raw(&device, 0, "msg_oob_handshake", frame_type);
                    let _ = socket.send(Message::Text(raw.into())).await;
                    while let Some(Ok(_)) = socket.next().await {}
                }
            }
        }
    });
    (issuer, attempts)
}

async fn run_until_exit(peer: Peer) -> (Option<ContainmentExit>, usize, tempfile::TempDir) {
    let (issuer, attempts) = containing_peer(peer).await;
    let dir = tempdir().unwrap();
    let device = DeviceId::parse("dev_contained").unwrap();
    let config = test_config(dir.path(), &device, &issuer);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let exit = tokio::time::timeout(
        Duration::from_secs(10),
        run(config, None, shutdown_rx, None),
    )
    .await
    .expect("containment must end run() without a reconnect delay");
    // Give a reconnect storm time to show up before counting attempts.
    tokio::time::sleep(Duration::from_millis(200)).await;
    (exit, attempts.load(Ordering::SeqCst), dir)
}

#[tokio::test]
async fn http_410_gone_exits_78_without_reconnect() {
    let (exit, attempts, dir) = run_until_exit(Peer::Gone).await;
    assert_eq!(exit, Some(ContainmentExit::Wiped { exit_code: 78 }));
    assert_eq!(attempts, 1, "410 must never reconnect");
    assert!(dir.path().join("wiped.flag").is_file());
}

#[tokio::test]
async fn close_4403_exits_78_without_reconnect() {
    let (exit, attempts, dir) = run_until_exit(Peer::Close(4403)).await;
    assert_eq!(exit, Some(ContainmentExit::Wiped { exit_code: 78 }));
    assert_eq!(attempts, 1, "4403 must never reconnect");
    assert!(dir.path().join("wiped.flag").is_file());
}

#[tokio::test]
async fn close_4008_persists_lockdown_without_reconnect() {
    let (exit, attempts, dir) = run_until_exit(Peer::Close(4008)).await;
    assert_eq!(exit, Some(ContainmentExit::Lockdown));
    assert_eq!(attempts, 1, "4008 must never reconnect");
    assert!(dir.path().join("lockdown.flag").is_file());
    assert!(!dir.path().join("wiped.flag").exists());

    // A restart with the persisted flag never dials again.
    let (issuer, again) = containing_peer(Peer::Close(4008)).await;
    let device = DeviceId::parse("dev_contained").unwrap();
    let config = test_config(dir.path(), &device, &issuer);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let restarted =
        tokio::time::timeout(Duration::from_secs(5), run(config, None, shutdown_rx, None))
            .await
            .unwrap();
    assert_eq!(restarted, Some(ContainmentExit::Lockdown));
    assert_eq!(again.load(Ordering::SeqCst), 0, "flag blocks the dial");
}

/// #413 P1: a restart with a persisted wipe must report the wipe (so the
/// daemon exits 78) instead of `None`, which left local IPC serving.
#[tokio::test]
async fn restart_with_wiped_flag_requests_exit_78() {
    let (_, attempts, dir) = run_until_exit(Peer::Close(4403)).await;
    assert_eq!(attempts, 1);
    let (issuer, again) = containing_peer(Peer::Close(4403)).await;
    let device = DeviceId::parse("dev_contained").unwrap();
    let config = test_config(dir.path(), &device, &issuer);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let restarted =
        tokio::time::timeout(Duration::from_secs(5), run(config, None, shutdown_rx, None))
            .await
            .unwrap();
    assert_eq!(restarted, Some(ContainmentExit::Wiped { exit_code: 78 }));
    assert!(wipe_exit_requested());
    assert_eq!(again.load(Ordering::SeqCst), 0, "flag blocks the dial");
    let mut task = Some(tokio::spawn(async move { restarted }));
    assert_eq!(
        wait_for_wipe(&mut task).await,
        ContainmentExit::Wiped { exit_code: 78 }
    );
}

/// #402 P0-2: a control-plane lockdown flips the runtime's in-memory bit
/// immediately, live and on restart, not only after a daemon restart.
#[tokio::test]
async fn control_plane_lockdown_flips_runtime_lockdown_in_memory() {
    let base = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(base.path());
    paths.ensure_layout().unwrap();
    let runtime = Arc::new(Mutex::new(DaemonRuntime::open(&paths).unwrap()));
    assert!(!runtime.lock().await.is_lockdown());
    let (issuer, attempts) = containing_peer(Peer::Close(4008)).await;
    let device = DeviceId::parse("dev_contained").unwrap();
    let config = test_config(&paths.state_dir, &device, &issuer);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let exit = tokio::time::timeout(
        Duration::from_secs(10),
        run(config, Some(Arc::clone(&runtime)), shutdown_rx, None),
    )
    .await
    .unwrap();
    assert_eq!(exit, Some(ContainmentExit::Lockdown));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert!(
        runtime.lock().await.is_lockdown(),
        "in-memory bit converged"
    );

    // Restart: the runtime reads the transport's (device-bound JSON) flag
    // fail-closed, and the transport reports the lockdown without dialing.
    let reopened = Arc::new(Mutex::new(DaemonRuntime::open(&paths).unwrap()));
    assert!(reopened.lock().await.is_lockdown());
    let config = test_config(&paths.state_dir, &device, &issuer);
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let restarted = run(config, Some(reopened), shutdown_rx, None).await;
    assert_eq!(restarted, Some(ContainmentExit::Lockdown));
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
}

/// A containment frame arriving mid-handshake (instead of `challenge`) ends
/// `run()` with the containment exit, persists the flag, and never reconnects.
#[tokio::test]
async fn control_frames_mid_handshake_enforce_containment() {
    for (frame_type, expected) in CONTROL_FRAMES {
        let (exit, attempts, dir) = run_until_exit(Peer::Frame(frame_type)).await;
        let (want, flag) = if expected == Signal::LockdownFrame {
            (ContainmentExit::Lockdown, "lockdown.flag")
        } else {
            (ContainmentExit::Wiped { exit_code: 78 }, "wiped.flag")
        };
        assert_eq!(exit, Some(want), "{frame_type}");
        assert_eq!(attempts, 1, "{frame_type} must never reconnect");
        assert!(dir.path().join(flag).is_file(), "{frame_type}");
    }
}

/// Out-of-band `seq: 0` containment is accepted against an advanced replay
/// cursor without advancing, remembering, or persisting anything.
#[test]
fn seq_zero_containment_frames_bypass_the_cursor_without_mutating_it() {
    let dir = tempdir().unwrap();
    let device = DeviceId::parse("dev_out_of_band").unwrap();
    let config = test_config(dir.path(), &device, "http://127.0.0.1:9");
    for (frame_type, expected) in CONTROL_FRAMES {
        let mut state = AgentTransportState::fresh(&config.issuer, &device);
        state.last_server_seq = 5;
        let raw = inbound_raw(&device, 0, "msg_oob", frame_type);
        let Ok(InboundFrame::New { envelope, .. }) =
            parse_and_record_inbound(&raw, &config, &mut state)
        else {
            panic!("{frame_type} with seq 0 must be accepted");
        };
        assert_eq!(
            Signal::from_frame_type(&envelope.message_type),
            Some(expected)
        );
        assert_eq!(state.last_server_seq, 5, "{frame_type} advanced the cursor");
        assert!(!state.has_seen_message("msg_oob"), "{frame_type}");
        assert!(!config.state_path.exists(), "{frame_type} persisted state");
    }
}

/// The exemption is exactly `seq == 0` containment for this device.
#[test]
fn seq_zero_exemption_does_not_widen_replay_or_device_checks() {
    let dir = tempdir().unwrap();
    let device = DeviceId::parse("dev_out_of_band").unwrap();
    let other = DeviceId::parse("dev_someone_else").unwrap();
    let config = test_config(dir.path(), &device, "http://127.0.0.1:9");
    let mut state = AgentTransportState::fresh(&config.issuer, &device);
    state.last_server_seq = 5;
    for (raw, want) in [
        (inbound_raw(&device, 0, "msg_a", "ping"), "did not advance"),
        (
            inbound_raw(&device, 3, "msg_b", "control.wipe"),
            "did not advance",
        ),
        (
            inbound_raw(&other, 0, "msg_c", "control.revoke"),
            "device_id mismatch",
        ),
    ] {
        let Err(error) = parse_and_record_inbound(&raw, &config, &mut state) else {
            panic!("{raw} must be rejected");
        };
        assert!(error.contains(want), "{error}");
    }
    assert_eq!(state.last_server_seq, 5);
    assert!(!config.state_path.exists());
}

/// Containment frames end the live session with the exact sentinel that
/// `run()` classifies, both in-band and out-of-band (`seq: 0`).
#[tokio::test]
async fn control_frames_end_the_live_session_with_containment() {
    for ((frame_type, expected), seq) in CONTROL_FRAMES
        .into_iter()
        .flat_map(|frame| [(frame, 6), (frame, 0)])
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let dir = tempdir().unwrap();
        let device = DeviceId::parse("dev_control_frame").unwrap();
        let config = test_config(dir.path(), &device, &issuer);
        let server_device = device.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let raw = json!({
                "protocol": PROTOCOL_DEVICE_V1,
                "message_id": "msg_control",
                "type": frame_type,
                "device_id": server_device.as_str(),
                "seq": seq,
                "sent_at": Timestamp::now(),
                "payload": {},
            });
            socket
                .send(Message::Text(raw.to_string().into()))
                .await
                .unwrap();
            let _ = socket.next().await;
        });
        let mut state = AgentTransportState::fresh(&config.issuer, &device);
        state.last_server_seq = 5;
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (mut socket, _) = tokio_tungstenite::connect_async(config.ws_url.as_str())
            .await
            .unwrap();
        let error = live_loop(
            &mut socket,
            &config,
            None,
            &mut state,
            &mut shutdown_rx,
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(Signal::from_error(&error), Some(expected), "{frame_type}");
        let cursor = if seq == 0 { 5 } else { seq };
        assert_eq!(state.last_server_seq, cursor, "{frame_type} seq {seq}");
        drop(socket);
        server.await.unwrap();
    }
}
