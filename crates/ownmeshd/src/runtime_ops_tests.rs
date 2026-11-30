//! Regression tests for filesystem and log operation results (#361).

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
