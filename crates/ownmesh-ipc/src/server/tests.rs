use super::*;
use crate::client::{ClientOptions, IpcClient};
use crate::endpoint::IpcBus;
use crate::rpc::methods as m;
use std::time::Duration;
/// Owner-only tempdir: `tempfile` respects the process umask, and the
/// daemon custody attestation rejects group/world-writable ancestors, so
/// tests pin mode 0700 to stay umask-independent.
fn tempdir() -> std::io::Result<tempfile::TempDir> {
    let dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

#[tokio::test]
async fn pre_hello_length_limit_is_enforced_without_waiting_for_the_body() {
    use tokio::io::AsyncWriteExt;

    let dir = tempdir().unwrap();
    let endpoint = Endpoint::default_for(dir.path(), IpcBus::Daemon);
    let listener = LocalListener::bind(endpoint.clone()).await.unwrap();
    let server = IpcServer::new(
        ServerConfig::new(endpoint.clone(), AuthGate::local_user(), "test", "0.0.1"),
        reject_unknown_handler(),
    );
    let send_header = async {
        let mut client = crate::transport::connect(&endpoint).await.unwrap();
        client
            .write_all(&(MAX_PRE_HELLO_FRAME_BYTES + 1).to_be_bytes())
            .await
            .unwrap();
        client
    };
    let read_hello = async {
        let mut conn = listener.accept().await.unwrap();
        server.handshake(&mut conn).await
    };
    let (_client, result) = timeout(Duration::from_secs(2), async {
        tokio::join!(send_header, read_hello)
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(IpcError::Framing(_))));
}

#[tokio::test]
async fn hello_timeout_disconnects_from_a_silent_server() {
    let dir = tempdir().unwrap();
    let endpoint = Endpoint::default_for(dir.path(), IpcBus::Daemon);
    let _listener = LocalListener::bind(endpoint.clone()).await.unwrap();
    let client = IpcClient::new(
        endpoint,
        dir.path(),
        ClientIdentity::new("test", "0.0.1"),
        ClientOptions {
            max_reconnect_attempts: 0,
            request_timeout: Duration::from_millis(50),
            ..ClientOptions::default()
        },
    );
    let result = timeout(Duration::from_secs(2), client.ping())
        .await
        .unwrap();
    assert!(matches!(result, Err(IpcError::Timeout)));
}

#[tokio::test]
async fn second_hello_cannot_switch_bound_identity() {
    use crate::frame::{read_frame, write_frame};
    use crate::rpc::{HelloParams, RpcRequest, RpcResponse};
    use crate::transport::connect;

    let dir = tempdir().unwrap();
    let endpoint = Endpoint::default_for(dir.path(), IpcBus::Daemon);
    let auth = AuthGate::local_user();
    let cred_a = auth
        .issue_client_credential("agent-a", auth.own_user_id())
        .unwrap();
    let cred_b = auth
        .issue_client_credential("agent-b", auth.own_user_id())
        .unwrap();
    let server = Arc::new(IpcServer::new(
        ServerConfig::new(endpoint.clone(), auth, "test", "0.0.1"),
        reject_unknown_handler(),
    ));
    let serve = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        let _ = serve.serve().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Attack path: raw second HELLO on the same connection must not rebind.
    let mut conn = connect(&endpoint).await.expect("connect");
    let hello_a = RpcRequest::new(
        m::HELLO,
        Some(json!(HelloParams {
            token: String::new(),
            client_name: "label-a".into(),
            owner: Some("spoofed-owner-a".into()),
            client_version: Some("1.0.0".into()),
            client_credential: Some(cred_a),
        })),
    );
    write_frame(&mut conn, &hello_a.to_bytes().unwrap())
        .await
        .unwrap();
    let first = RpcResponse::from_bytes(&read_frame(&mut conn).await.unwrap()).unwrap();
    let first_val = first.into_result().expect("first hello ok");
    assert_eq!(first_val["principal"], "client:agent-a");

    let hello_b = RpcRequest::new(
        m::HELLO,
        Some(json!(HelloParams {
            token: String::new(),
            client_name: "label-b-as-admin".into(),
            owner: Some("spoofed-owner-b".into()),
            client_version: Some("9.9.9".into()),
            client_credential: Some(cred_b.clone()),
        })),
    );
    write_frame(&mut conn, &hello_b.to_bytes().unwrap())
        .await
        .unwrap();
    let second = RpcResponse::from_bytes(&read_frame(&mut conn).await.unwrap()).unwrap();
    match second.into_result() {
        Err(IpcError::Remote { code, message }) => {
            assert_eq!(code, app_error::UNAUTHORIZED);
            assert!(
                message.to_ascii_lowercase().contains("already bound"),
                "{message}"
            );
        }
        other => panic!("second hello must fail closed, got {other:?}"),
    }

    // Bound identity remains agent-a for subsequent methods on this conn.
    let ping_req = RpcRequest::new(m::PING, None);
    write_frame(&mut conn, &ping_req.to_bytes().unwrap())
        .await
        .unwrap();
    let ping_resp = RpcResponse::from_bytes(&read_frame(&mut conn).await.unwrap()).unwrap();
    ping_resp
        .into_result()
        .expect("ping under original principal");

    // A fresh connection may authenticate as agent-b.
    let client_b = IpcClient::new(
        server.config().endpoint.clone(),
        dir.path(),
        ClientIdentity::new("label-b", "1.0.0"),
        ClientOptions {
            max_reconnect_attempts: 0,
            ..ClientOptions::default()
        },
    )
    .with_client_credential(cred_b);
    client_b.ping().await.expect("other principal on new conn");

    server.request_shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn self_reported_name_does_not_become_principal() {
    let dir = tempdir().unwrap();
    let endpoint = Endpoint::default_for(dir.path(), IpcBus::Daemon);
    let handler: MethodHandler = Arc::new(|_m, _p, client| {
        Box::pin(async move { Ok(json!({ "principal": client.client_name })) })
    });
    let server = Arc::new(IpcServer::new(
        ServerConfig::new(endpoint.clone(), AuthGate::local_user(), "test", "0.0.1"),
        handler,
    ));
    let serve = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        let _ = serve.serve().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = IpcClient::new(
        endpoint,
        dir.path(),
        ClientIdentity::new("i-am-root", "1.0.0"),
        ClientOptions {
            max_reconnect_attempts: 0,
            ..ClientOptions::default()
        },
    );
    let got = client.call("echo.who", None).await.expect("call");
    let principal = got["principal"].as_str().unwrap();
    assert_ne!(principal, "i-am-root");
    assert!(
        principal.starts_with("user:"),
        "expected OS-derived principal, got {principal}"
    );

    server.request_shutdown();
    let _ = handle.await;
}

#[tokio::test]
async fn revoked_principal_rejected_on_hello_and_dispatch() {
    let dir = tempdir().unwrap();
    let revoked: RevokedClients = Arc::new(RwLock::new(HashSet::new()));
    let endpoint = Endpoint::default_for(dir.path(), IpcBus::Daemon);
    let auth = AuthGate::local_user();
    let cred = auth
        .issue_client_credential("agent-a", auth.own_user_id())
        .unwrap();
    let handler: MethodHandler = Arc::new(|_m, _p, client| {
        Box::pin(async move { Ok(json!({ "client": client.client_name })) })
    });
    let server = Arc::new(IpcServer::new(
        ServerConfig::new(endpoint.clone(), auth, "test", "0.0.1")
            .with_revoked_clients(Arc::clone(&revoked)),
        handler,
    ));
    let serve = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        let _ = serve.serve().await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let client = IpcClient::new(
        endpoint.clone(),
        dir.path(),
        ClientIdentity::new("ignored-label", "1.0.0"),
        ClientOptions {
            max_reconnect_attempts: 0,
            ..ClientOptions::default()
        },
    )
    .with_client_credential(cred.clone());
    let ok = client
        .call("echo.who", None)
        .await
        .expect("pre-revoke call");
    assert_eq!(ok["client"], "client:agent-a");

    revoked.write().unwrap().insert("client:agent-a".into());

    let denied = client
        .call("echo.who", None)
        .await
        .expect_err("post-revoke dispatch");
    match denied {
        IpcError::Remote { code, .. } => assert_eq!(code, app_error::TOKEN_REVOKED),
        other => panic!("unexpected {other:?}"),
    }

    client.disconnect().await;
    let hello_denied = client
        .call(m::STATUS, None)
        .await
        .expect_err("revoked hello");
    match hello_denied {
        IpcError::Remote { code, .. } => assert_eq!(code, app_error::TOKEN_REVOKED),
        IpcError::Unauthorized(_) => {}
        other => panic!("unexpected {other:?}"),
    }

    // Alias bypass: reconnect with a different self-reported name + same credential.
    let alias = IpcClient::new(
        endpoint,
        dir.path(),
        ClientIdentity::new("totally-different-alias", "9.9.9"),
        ClientOptions {
            max_reconnect_attempts: 0,
            ..ClientOptions::default()
        },
    )
    .with_client_credential(cred);
    let alias_denied = alias.status().await.expect_err("alias must stay revoked");
    match alias_denied {
        IpcError::Remote { code, .. } => assert_eq!(code, app_error::TOKEN_REVOKED),
        IpcError::Unauthorized(_) => {}
        other => panic!("unexpected {other:?}"),
    }

    server.request_shutdown();
    let _ = handle.await;
}
