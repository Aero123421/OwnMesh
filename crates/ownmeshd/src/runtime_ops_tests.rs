//! Regression tests for filesystem, log (#361) and review page operation results.

use super::*;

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
async fn unified_patch_reports_the_patched_file_size_not_the_diff_length() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let runtime = DaemonRuntime::open(&paths).unwrap();
    let file = paths.state_dir.join("workspace").join("notes.txt");
    std::fs::write(&file, b"a\nb\n").unwrap();
    let diff = "--- a/notes.txt\n+++ b/notes.txt\n@@ -1,2 +1,2 @@\n a\n-b\n+bee\n";
    let params: FsWriteParams = serde_json::from_value(json!({
        "path": "notes.txt",
        "content": diff,
        "patch_format": "unified",
        "expected_sha256": sha256_hex(b"a\nb\n"),
    }))
    .unwrap();

    let written = runtime.execute_fs_write(&params).await.unwrap();

    assert_eq!(std::fs::read(&file).unwrap(), b"a\nbee\n");
    assert_eq!(written["bytes_written"], json!(6));
    assert_eq!(written["patch_format"], "unified");
}

#[tokio::test]
async fn rejected_log_arguments_are_invalid_params_not_internal_errors() {
    let dir = tempdir().unwrap();
    let paths = OwnMeshPaths::for_base(dir.path());
    let runtime = DaemonRuntime::open(&paths).unwrap();
    let params: LogsQueryParams =
        serde_json::from_value(json!({ "provider": "docker", "container": "bad name" })).unwrap();

    match runtime.execute_logs_query(&params) {
        Err(IpcError::Remote { code, message }) => {
            assert_eq!(code, app_error::INVALID_PARAMS, "{message}");
            assert!(message.contains("invalid container name"), "{message}");
        }
        other => panic!("expected INVALID_PARAMS, got {other:?}"),
    }
}

/// A maximum-size remote review page (byte arrays spread across the most
/// chunks a spool may hold) must still be a sendable `operation.result`;
/// otherwise the Agent refuses its own result and drops the session.
#[test]
fn largest_review_page_fits_one_operation_result_envelope() {
    let per_chunk = REVIEW_PAGE_MAX_BYTES / 64;
    let page = review_manifest::ReviewResultPage {
        base_cursor: 0,
        next_cursor: REVIEW_PAGE_MAX_BYTES as u64,
        total_bytes: u64::MAX >> 12,
        truncated: true,
        sha256: "0".repeat(64),
        chunks: (0..64)
            .map(|_| ReviewResultChunk {
                kind: ResultKind::TestStdout,
                test_index: Some(0),
                bytes: vec![0xff; per_chunk],
            })
            .collect(),
    };
    let envelope = json!({
        "protocol": "ownmesh.device/1.0",
        "message_id": "msg_01REVIEWPAGE",
        "type": "operation.result",
        "device_id": "dev_review",
        "correlation_id": "op_01REVIEWPAGE",
        "seq": 1,
        "sent_at": "2026-08-06T00:00:02Z",
        "payload": {
            "operation_contract": "ownmesh.operation/1.0",
            "operation_id": "op_01REVIEWPAGE",
            "status": "completed",
            "result": page,
        },
    });
    ownmesh_protocol::OperationEnvelope::parse_slice(&serde_json::to_vec(&envelope).unwrap())
        .expect("a full review page must stay a valid operation.result envelope");
    // Reconnect replay keeps the full result only within the durable budget.
    let payload = serde_json::to_vec(&envelope["payload"]).unwrap().len();
    assert!(
        payload <= REVIEW_REPLY_PAYLOAD_BUDGET,
        "{payload} JSON bytes for a {REVIEW_PAGE_MAX_BYTES}-byte page"
    );
}
