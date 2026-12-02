//! Remote wipe regressions (#413 P0-2): signed `/wipe-ack` byte-compatible
//! with `packages/control-plane/src/tombstone.ts`, idempotent erasure, and
//! the restart gate. Every test uses temp dirs and an in-memory secret store;
//! nothing here may resolve the real OwnMesh paths or OS keychain.

use super::super::reliability_tests::test_config;
use super::super::tests::tempdir;
use super::super::*;
use super::*;
use ownmesh_identity::{store_device_credential, MemorySecretStore, SecretBytes};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const SIG: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn tombstone_json(device: &str, mode: &str) -> Value {
    json!({
        "v": 2, "device_id": device, "tenant_id": "ten_1", "mode": mode,
        "contained_at_ms": 1_700_000_000_000_u64, "sig": SIG,
    })
}

fn verify(public_hex: &str, message: &str, signature_hex: &str) -> bool {
    let public = hex::decode(public_hex).unwrap();
    let signature = hex::decode(signature_hex).unwrap();
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public)
        .verify(message.as_bytes(), &signature)
        .is_ok()
}

#[test]
fn wipe_ack_matches_the_control_plane_verification_format() {
    let key = DeviceKeyPair::generate();
    let tombstone = Tombstone::wipe_for(&tombstone_json("dev_w", "wipe"), "dev_w").unwrap();
    let body = wipe_ack_body(&key, "dev_w", &tombstone, 1_700_000_000_500);
    // `wipeAckMessage`: ["ownmesh.wipe-ack/v2", deviceId, tombstoneSig, String(ackedAtMs)].join("\n")
    let message = format!("ownmesh.wipe-ack/v2\ndev_w\n{SIG}\n1700000000500");
    assert_eq!(wipe_ack_message("dev_w", SIG, 1_700_000_000_500), message);
    assert_eq!(body["acked_at_ms"], 1_700_000_000_500_u64);
    assert_eq!(body["tombstone_sig"], SIG);
    let signature = body["signature"].as_str().unwrap();
    assert_eq!(signature.len(), 128, "hex Ed25519 signature");
    let public = key.public_identity().public_key_hex;
    assert!(verify(&public, &message, signature));
    assert!(!verify(
        &public,
        &message.replace("dev_w", "dev_x"),
        signature
    ));
    assert_eq!(body.as_object().unwrap().len(), 3);
    assert!(body.to_string().len() < 2048, "Worker body limit");

    // A host clock behind containment is clamped (Worker rejects acked < contained).
    let early = wipe_ack_body(&key, "dev_w", &tombstone, 5);
    assert_eq!(early["acked_at_ms"], 1_700_000_000_000_u64);
}

#[test]
fn only_a_wipe_tombstone_for_this_device_orders_erasure() {
    assert!(Tombstone::wipe_for(&tombstone_json("dev_w", "wipe"), "dev_w").is_some());
    assert!(Tombstone::wipe_for(&tombstone_json("dev_w", "revoke"), "dev_w").is_none());
    assert!(Tombstone::wipe_for(&tombstone_json("dev_other", "wipe"), "dev_w").is_none());
    let mut bad_sig = tombstone_json("dev_w", "wipe");
    bad_sig["sig"] = json!("short");
    assert!(Tombstone::wipe_for(&bad_sig, "dev_w").is_none());
    assert!(Tombstone::wipe_for(&json!({}), "dev_w").is_none());
}

fn seed_local_state(dir: &Path, store: &MemorySecretStore) {
    for (path, bytes) in [
        ("keystore/device-private-key.oms", b"sealed".as_slice()),
        ("keystore/device-private-key.unlock", b"unlock"),
        ("sessions/sessions.json", b"{}"),
        ("sessions/spool/s1.log", b"output"),
        ("transfers/.plan_1.1.part", b"plaintext"),
        ("op-journal.json", b"{}"),
        ("auth_session.json", b"{}"),
        ("client-credentials.json", b"{}"),
        ("management-client.credential", b"secret"),
        ("agent-transport-state.json", b"{}"),
        ("policy-unrelated.toml", b"kept"),
    ] {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    for purpose in SECRET_PURPOSES {
        store
            .store(purpose, &SecretBytes::new(vec![7; 32]))
            .unwrap();
    }
}

#[test]
fn wipe_local_state_erases_secrets_spool_parts_and_journal_and_keeps_the_flag() {
    let dir = tempdir().unwrap();
    let store = MemorySecretStore::default();
    seed_local_state(dir.path(), &store);

    let report = wipe_local_state(dir.path(), &store);
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    for purpose in SECRET_PURPOSES {
        assert!(store.load(purpose).unwrap().is_none(), "{purpose:?}");
    }
    for gone in STATE_FILES.iter().chain(STATE_DIRS.iter()) {
        assert!(!dir.path().join(gone).exists(), "{gone} survived the wipe");
    }
    assert!(dir.path().join("policy-unrelated.toml").exists());
    assert!(dir.path().join("wiped.flag").is_file());
    assert!(wipe_exit_requested());

    // Idempotent: a second pass erases nothing and fails nothing.
    let again = wipe_local_state(dir.path(), &store);
    assert!(
        again.erased.is_empty() && again.failed.is_empty(),
        "{again:?}"
    );
}

#[test]
fn restart_gate_reruns_erasure_and_ignores_a_reenrolled_device() {
    let dir = tempdir().unwrap();
    let store = MemorySecretStore::default();
    assert!(!enforce_wipe_with(dir.path(), Some(&store)), "no flag");

    let device = DeviceId::parse("dev_wiped").unwrap();
    containment::enforce(dir.path(), &device, containment::Signal::WipeFrame, true)
        .1
        .unwrap();
    seed_local_state(dir.path(), &store);
    store_device_credential(
        &store,
        "https://cp.example",
        "dev_wiped",
        &ownmesh_identity::SecretString::new("dcred_x"),
    )
    .unwrap();
    assert!(enforce_wipe_with(dir.path(), Some(&store)));
    assert!(!dir.path().join("keystore").exists());
    assert!(store
        .load(SecretPurpose::DeviceCredential)
        .unwrap()
        .is_none());
    assert!(dir.path().join("wiped.flag").is_file());
    // Still wiped on the next start, even with no credential at all.
    assert!(enforce_wipe_with(dir.path(), Some(&store)));
    assert!(enforce_wipe_with(dir.path(), None));

    // Re-enrollment under a new device id lifts the stale flag.
    store_device_credential(
        &store,
        "https://cp.example",
        "dev_new",
        &ownmesh_identity::SecretString::new("dcred_y"),
    )
    .unwrap();
    assert!(!enforce_wipe_with(dir.path(), Some(&store)));
}

#[test]
fn revoke_flag_exits_78_without_erasure() {
    let dir = tempdir().unwrap();
    let store = MemorySecretStore::default();
    seed_local_state(dir.path(), &store);
    let device = DeviceId::parse("dev_revoked").unwrap();
    containment::enforce(dir.path(), &device, containment::Signal::RevokeFrame, false)
        .1
        .unwrap();
    assert!(enforce_wipe_with(dir.path(), Some(&store)));
    assert!(
        dir.path().join("keystore").exists(),
        "revoke keeps local state"
    );
}

/// Serve a `control.wipe` (with tombstone) mid-handshake, then capture the
/// `/wipe-ack` POST on the next connection.
async fn wiping_peer(device: DeviceId) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
        let raw = json!({
            "protocol": PROTOCOL_DEVICE_V1, "message_id": "msg_wipe", "type": "control.wipe",
            "device_id": device.as_str(), "seq": 0, "sent_at": Timestamp::now(),
            "payload": { "mode": "wipe", "tombstone": tombstone_json(device.as_str(), "wipe") },
        });
        socket
            .send(Message::Text(raw.to_string().into()))
            .await
            .unwrap();
        let (mut http, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        while !String::from_utf8_lossy(&request).ends_with('}') {
            let read = http.read(&mut chunk).await.unwrap();
            assert!(read > 0, "connection closed before the body");
            request.extend_from_slice(&chunk[..read]);
        }
        http.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
        String::from_utf8(request).unwrap()
    });
    (issuer, server)
}

#[tokio::test]
async fn control_wipe_sends_a_signed_ack_and_records_erasure() {
    let device = DeviceId::parse("dev_wipe_ack").unwrap();
    let (issuer, server) = wiping_peer(device.clone()).await;
    let dir = tempdir().unwrap();
    let config = test_config(dir.path(), &device, &issuer);
    let public = config.key.public_identity().public_key_hex;
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let exit = tokio::time::timeout(
        Duration::from_secs(10),
        run(config, None, shutdown_rx, None),
    )
    .await
    .unwrap();
    assert_eq!(exit, Some(ContainmentExit::Wiped { exit_code: 78 }));
    let request = server.await.unwrap();
    assert!(
        request.starts_with("POST /v1/devices/dev_wipe_ack/wipe-ack HTTP/1.1\r\n"),
        "{request}"
    );
    assert!(!request.to_ascii_lowercase().contains("authorization"));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let acked = body["acked_at_ms"].as_u64().unwrap();
    let message = wipe_ack_message("dev_wipe_ack", SIG, acked);
    assert!(verify(
        &public,
        &message,
        body["signature"].as_str().unwrap()
    ));
    assert_eq!(
        containment::wiped_flag(dir.path()),
        Some(containment::WipedFlag {
            device_id: Some("dev_wipe_ack".into()),
            erase: true
        })
    );
}

#[test]
fn ipv6_literal_host_is_unbracketed_for_dial_and_tls_name() {
    assert_eq!(super::super::dial::unbracketed_host("[::1]"), "::1");
    assert_eq!(
        super::super::dial::unbracketed_host("cp.example"),
        "cp.example"
    );
    let name = rustls::pki_types::ServerName::try_from(
        super::super::dial::unbracketed_host("[::1]").to_owned(),
    );
    assert!(matches!(
        name,
        Ok(rustls::pki_types::ServerName::IpAddress(_))
    ));
}

#[tokio::test]
async fn wipe_ack_reaches_an_ipv6_literal_issuer() {
    let Ok(listener) = TcpListener::bind("[::1]:0").await else {
        return; // No IPv6 loopback on this host.
    };
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut http, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        while !String::from_utf8_lossy(&request).ends_with('}') {
            let read = http.read(&mut chunk).await.unwrap();
            assert!(read > 0, "connection closed before the body");
            request.extend_from_slice(&chunk[..read]);
        }
        http.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
        String::from_utf8(request).unwrap()
    });
    let issuer = format!("http://{addr}");
    let device = DeviceId::parse("dev_wipe_v6").unwrap();
    let dir = tempdir().unwrap();
    let config = test_config(dir.path(), &device, &issuer);
    let url = Url::parse(&format!("{issuer}/v1/devices/dev_wipe_v6/wipe-ack")).unwrap();
    assert_eq!(post_json(&config, &url, "{}").await, Ok(204));
    let request = server.await.unwrap();
    assert!(
        request.contains(&format!("\r\nHost: [::1]:{}\r\n", addr.port())),
        "{request}"
    );
}

#[test]
fn persisted_wipe_completes_even_when_config_is_missing_or_corrupt() {
    let dir = tempdir().unwrap();
    let paths = ownmesh_config::OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();
    std::fs::write(paths.config_file(), b"not valid toml = = =").unwrap();
    std::fs::write(
        paths.state_dir.join("agent-transport-state.json"),
        b"{\"stale\":1}",
    )
    .unwrap();
    let device = DeviceId::parse("dev_wipe_corrupt_cfg").unwrap();
    let (_, persisted) = containment::enforce(
        &paths.state_dir,
        &device,
        containment::Signal::WipeFrame,
        true,
    );
    assert!(persisted.is_ok());

    assert!(enforce_persisted_wipe(&paths, None));
    assert!(!paths.state_dir.join("agent-transport-state.json").exists());
    assert!(containment::wiped_flag(&paths.state_dir).is_some());
}

#[test]
fn f02_wipe_erases_real_session_supervisor_spool_credentials_and_runtime_artefacts() {
    use crate::runtime::state_inventory::{
        APPROVALS_FILE, GRANTS_FILE, IDEMPOTENCY_JOURNAL_FILE, REVIEWS_DIR, SESSION_SUPERVISOR_DIR,
        SESSION_TRANSITIONS_DIR,
    };
    use ownmesh_session_host::{HostIoMode, HostManifest, OwnerSpool, SupervisorIpcServer};

    let dir = tempdir().unwrap();
    let paths = ownmesh_config::OwnMeshPaths::for_base(dir.path());
    paths.ensure_layout().unwrap();

    // Construct real session-supervisor state (management credential + owner-output.spool)
    // using the exact constructors production uses.
    let supervisor_dir = paths.state_dir.join(SESSION_SUPERVISOR_DIR);
    let (_server, _bootstrap) =
        SupervisorIpcServer::new(&supervisor_dir, &paths.runtime_dir).unwrap();
    let spool = OwnerSpool::create(
        &supervisor_dir,
        HostManifest {
            session_id: "ses_f02_wipe".into(),
            device_id: "dev_f02".into(),
            workspace_id: "ws_default".into(),
            owner_principal: "owner:alice".into(),
            io_mode: HostIoMode::Pty,
            controller_attached: true,
            host_nonce: "nonce_f02_secret_value".into(),
            controller_epoch: 1,
            binding_expires_unix: 1_900_000_600,
            host_expires_unix: 1_900_003_600,
            last_transition: None,
        },
    )
    .unwrap();
    spool
        .append(b"SYNTHETIC_SECRET_SESSION_OUTPUT_F02")
        .unwrap();

    // Also seed approvals, grants, backup journal, transitions, reviews, and preserved audit log.
    for (rel, content) in [
        (
            APPROVALS_FILE,
            b"{\"apr_1\":{\"secret\":\"write-body\"}}".as_slice(),
        ),
        ("approvals.json.bak", b"{}"),
        (GRANTS_FILE, b"[]"),
        ("op-journal.json.bak", b"{\"old\":\"stdout\"}"),
        (IDEMPOTENCY_JOURNAL_FILE, b"{}"),
        ("session-transitions/tx1.json", b"{}"),
        ("reviews/manifest.json", b"{}"),
        ("logs/audit.jsonl", b"{\"event\":\"preserved\"}\n"),
    ] {
        let p = paths.state_dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, content).unwrap();
    }

    assert!(supervisor_dir
        .join("session-supervisor-credentials")
        .exists());
    assert!(supervisor_dir
        .join("ses_f02_wipe")
        .join("owner-output.spool")
        .is_file());

    let store = MemorySecretStore::default();
    let report = wipe_local_state(&paths.state_dir, &store);
    assert!(
        report.failed.is_empty(),
        "wipe failures: {:?}",
        report.failed
    );
    assert!(
        !supervisor_dir.exists(),
        "session-supervisor spool and credentials must be erased"
    );
    assert!(!paths.state_dir.join(APPROVALS_FILE).exists());
    assert!(!paths.state_dir.join("approvals.json.bak").exists());
    assert!(!paths.state_dir.join(GRANTS_FILE).exists());
    assert!(!paths.state_dir.join("op-journal.json.bak").exists());
    assert!(!paths.state_dir.join(IDEMPOTENCY_JOURNAL_FILE).exists());
    assert!(!paths.state_dir.join(SESSION_TRANSITIONS_DIR).exists());
    assert!(!paths.state_dir.join(REVIEWS_DIR).exists());

    // Preserved audit evidence and wiped.flag remain intact.
    assert!(paths.state_dir.join("logs/audit.jsonl").is_file());
    assert!(paths.state_dir.join("wiped.flag").is_file());

    // Idempotent second pass.
    let second = wipe_local_state(&paths.state_dir, &store);
    assert!(
        second.erased.is_empty() && second.failed.is_empty(),
        "{second:?}"
    );
}
