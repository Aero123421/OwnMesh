#![cfg(unix)]

use ownmesh_exec::{run_command, run_command_cancellable, CommandKind, RunRequest};
use std::collections::HashMap;
use std::time::Duration;

fn shell(script: &str, timeout_ms: u64) -> RunRequest {
    RunRequest {
        kind: CommandKind::Structured,
        program: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        cwd: None,
        env: HashMap::new(),
        stdin: None,
        timeout_ms: Some(timeout_ms),
        max_output_bytes: 512 * 1024,
        idempotency_key: None,
        sandbox: None,
    }
}

#[test]
fn dropped_cancel_sender_does_not_starve_timeout() {
    // A Tokio timer on the same thread cannot detect a non-yielding select loop.
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        drop(tx);
        let result = runtime.block_on(run_command_cancellable(
            &shell("exec sleep 5", 100),
            None,
            Some(rx),
        ));
        done.send(result).unwrap();
    });
    let result = result
        .recv_timeout(Duration::from_secs(3))
        .expect("closed cancel receiver must not spin or starve the timeout")
        .unwrap();
    assert!(result.timed_out);
}

#[tokio::test]
async fn large_stdout_before_stdin_is_drained_concurrently() {
    const SIZE: usize = 128 * 1024;
    let input = "i".repeat(SIZE);
    let mut request = shell("head -c 131072 /dev/zero; exec cat", 3_000);
    request.stdin = Some(input.clone());
    let result = tokio::time::timeout(Duration::from_secs(5), run_command(&request, None))
        .await
        .expect("writing stdin must not block output collection or timeout")
        .unwrap();
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert!(!result.timed_out && !result.truncated);
    assert_eq!(result.stdout.len(), 2 * SIZE);
    assert!(result.stdout.as_bytes()[..SIZE].iter().all(|b| *b == 0));
    assert_eq!(&result.stdout[SIZE..], input);
}

#[tokio::test]
async fn flood_keeps_head_and_tail_without_killing_the_command() {
    let mut request = shell("printf first; head -c 262144 /dev/zero; printf last", 3_000);
    request.max_output_bytes = 192 * 1024;
    let result = run_command(&request, None).await.unwrap();
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert!(!result.timed_out && result.truncated);
    assert_eq!(result.stdout.len(), request.max_output_bytes);
    assert!(result.stdout.starts_with("first"));
    assert!(result.stdout.ends_with("last"));
}

#[tokio::test]
async fn no_stdin_is_closed_before_the_child_exits() {
    let result = run_command(&shell("cat; printf 'eof'", 1_000), None)
        .await
        .unwrap();
    assert_eq!(result.exit_code, Some(0));
    assert_eq!(result.stdout, "eof");
}

#[tokio::test]
async fn timeout_kills_a_group_whose_leader_already_exited() {
    let mut request = shell("(trap '' TERM; exec sleep 10) & echo $!", 500);
    request.cwd = Some(std::env::temp_dir());
    let result = run_command(&request, None).await.unwrap();
    assert!(result.timed_out);
    let pid = result.stdout.trim().parse::<i32>().unwrap();
    // The group signal is sent before the leader is reaped. Some kernels may
    // still show the killed orphan as a zombie; verify that it no longer runs.
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        let status = std::process::Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .output()
            .unwrap();
        if !status.status.success()
            || String::from_utf8_lossy(&status.stdout)
                .trim_start()
                .starts_with('Z')
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "descendant survived timeout"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
