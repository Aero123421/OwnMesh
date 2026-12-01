#![cfg(unix)]
#![forbid(unsafe_code)]

use ownmesh_session::{PtyCommand, PtySize};
use ownmesh_session_host::{HostManifest, SupervisorState};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::{sleep, timeout};

fn now() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn shell(script: &str) -> PtyCommand {
    PtyCommand {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        cwd: None,
        env: vec![],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_pty_write_does_not_hold_registry_or_prevent_termination() {
    let root = tempfile::tempdir().unwrap();
    let state = Arc::new(SupervisorState::new(root.path()));
    let now = now();
    let binding = state
        .spawn(
            HostManifest::new("ses_blocked", "dev", "ws", "owner", 1, now + 60, now + 600).unwrap(),
            shell("stty raw -echo; printf ready; exec sleep 10"),
            PtySize::default(),
        )
        .await
        .unwrap();
    timeout(Duration::from_secs(3), async {
        loop {
            if state.drain(&binding, 0, 4096, false).await.unwrap().bytes == b"ready" {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("fixture must be ready before writing");

    let mut write = tokio::spawn({
        let state = Arc::clone(&state);
        let binding = binding.clone();
        async move { state.write(&binding, &vec![b'a'; 64 * 1024]).await }
    });
    assert!(timeout(Duration::from_millis(150), &mut write)
        .await
        .is_err());
    timeout(Duration::from_secs(3), async {
        assert!(state.host_live(&binding.session_id).await);
        assert_eq!(
            state.drain(&binding, 0, 4096, false).await.unwrap().bytes,
            b"ready"
        );
        assert_eq!(
            state
                .rotate_binding(&binding, "new_owner", 2, now + 60)
                .await
                .unwrap_err(),
            "supervisor stdin write in progress"
        );
        state.terminate(&binding).await.unwrap();
    })
    .await
    .expect("blocked input must not stall drain, liveness, or termination");
    assert!(timeout(Duration::from_secs(2), write)
        .await
        .unwrap()
        .unwrap()
        .is_err());
    assert!(!state.host_live(&binding.session_id).await);
}

#[tokio::test]
async fn retired_session_cannot_be_spawned_again() {
    let root = tempfile::tempdir().unwrap();
    let now = now();
    let manifest =
        HostManifest::new("ses_retired", "dev", "ws", "owner", 1, now + 60, now + 600).unwrap();
    let state = SupervisorState::new(root.path());
    let binding = state
        .spawn(manifest.clone(), shell("exec sleep 10"), PtySize::default())
        .await
        .unwrap();
    state.terminate(&binding).await.unwrap();
    let replacement = PtyCommand {
        cwd: Some(root.path().to_str().unwrap().into()),
        ..shell("printf unexpected > marker")
    };
    let retired = SupervisorState::new(root.path());
    let error = retired
        .spawn(manifest, replacement, PtySize::default())
        .await
        .unwrap_err();
    assert!(error.contains("duplicate host refused"), "{error}");
    assert!(!root.path().join("marker").exists());
}
