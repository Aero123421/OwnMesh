//! Transport-level containment regressions: `4403`, `4008`, HTTP `410`, and
//! `control.wipe` / `control.lockdown` end the Agent session with zero
//! reconnect attempts, persist their flag, and report the required exit.

use super::containment::Signal;
use super::reliability_tests::test_config;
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
}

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
    assert_eq!(restarted, None);
    assert_eq!(again.load(Ordering::SeqCst), 0, "flag blocks the dial");
}

/// `control.wipe` / `control.lockdown` frames end the live session with the
/// exact containment sentinel that `run()` classifies.
#[tokio::test]
async fn control_frames_end_the_live_session_with_containment() {
    for (frame_type, expected) in [
        ("control.wipe", Signal::WipeFrame),
        ("control.lockdown", Signal::LockdownFrame),
    ] {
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
                "seq": 1,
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
        drop(socket);
        server.await.unwrap();
    }
}
