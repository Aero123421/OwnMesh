use super::*;
use serde_json::json;
use tempfile::tempdir;

fn write_n(writer: &mut AuditChainWriter, n: usize) {
    for i in 0..n {
        writer
            .append(&json!({ "op": "exec", "i": i, "ratio": 0.1 }))
            .unwrap();
    }
}

fn rewrite_line(path: &Path, index: usize, edit: impl FnOnce(&str) -> String) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    lines[index] = edit(&lines[index]);
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

fn chain_err(path: &Path) -> String {
    match verify_audit_chain(path) {
        Err(LogError::AuditChain(msg)) => msg,
        other => panic!("expected AuditChain error, got {other:?}"),
    }
}

#[test]
fn appends_verify_from_genesis() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let mut writer = AuditChainWriter::open(&path).unwrap();
    assert_eq!(writer.last_hash(), AUDIT_GENESIS_HASH);
    write_n(&mut writer, 3);

    let report = verify_audit_chain(&path).unwrap();
    assert_eq!(report.records, 3);
    assert_eq!((report.first_seq, report.last_seq), (1, 3));
    assert_eq!(report.last_hash, writer.last_hash());
    assert!(report.anchored_at_genesis);
}

#[test]
fn empty_or_missing_chain_verifies() {
    let dir = tempdir().unwrap();
    let report = verify_audit_chain(dir.path().join("absent.jsonl")).unwrap();
    assert_eq!(report.records, 0);
    assert_eq!(report.files, 0);
}

#[test]
fn reopened_writer_continues_the_chain() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    write_n(&mut AuditChainWriter::open(&path).unwrap(), 2);
    let mut writer = AuditChainWriter::open(&path).unwrap();
    assert_eq!(writer.seq(), 2);
    let appended = writer.append(&json!("third")).unwrap();
    assert_eq!(appended.seq, 3);
    assert_eq!(verify_audit_chain(&path).unwrap().records, 3);
}

#[test]
fn edited_event_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    write_n(&mut AuditChainWriter::open(&path).unwrap(), 3);
    rewrite_line(&path, 1, |l| l.replace("exec", "read"));
    assert!(chain_err(&path).contains("hash mismatch"));
}

#[test]
fn rehashed_edit_still_breaks_the_link() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    write_n(&mut AuditChainWriter::open(&path).unwrap(), 3);
    // Forge a self-consistent record 2; record 3's `prev` no longer matches.
    rewrite_line(&path, 1, |l| {
        let mut record: AuditRecord = serde_json::from_str(l).unwrap();
        record.event = "\"forged\"".into();
        record.hash = record.expected_hash();
        serde_json::to_string(&record).unwrap()
    });
    assert!(chain_err(&path).contains("chain broken"));
}

#[test]
fn removed_or_reordered_lines_are_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    write_n(&mut AuditChainWriter::open(&path).unwrap(), 4);
    let original = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = original.lines().collect();

    std::fs::write(&path, format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3])).unwrap();
    assert!(chain_err(&path).contains("chain broken"));

    std::fs::write(
        &path,
        format!("{}\n{}\n{}\n{}\n", lines[0], lines[2], lines[1], lines[3]),
    )
    .unwrap();
    assert!(chain_err(&path).contains("chain broken"));
}

#[test]
fn torn_tail_fails_closed_for_writer_and_verifier() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    write_n(&mut AuditChainWriter::open(&path).unwrap(), 2);
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(br#"{"seq":3,"ts_ms":1"#).unwrap();
    assert!(chain_err(&path).contains("partial last record"));
    assert!(matches!(
        AuditChainWriter::open(&path).unwrap_err(),
        LogError::AuditChain(_)
    ));
}

#[test]
fn rotation_keeps_the_chain_and_prunes_the_oldest_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let mut writer = AuditChainWriter::open_with_limits(&path, 600, 3).unwrap();
    write_n(&mut writer, 4);
    // Not yet pruned: still anchored at genesis across files.
    let early = verify_audit_chain(&path).unwrap();
    assert!(early.files > 1, "{early:?}");
    assert!(early.anchored_at_genesis);
    assert_eq!(early.records, 4);

    write_n(&mut writer, 30);
    assert!(rotated_path(&path, 2).exists());
    assert!(!rotated_path(&path, 3).exists(), "max_files = 3 in total");
    for file in [path.clone(), rotated_path(&path, 1), rotated_path(&path, 2)] {
        assert!(std::fs::metadata(&file).unwrap().len() <= 600);
    }
    let report = verify_audit_chain(&path).unwrap();
    assert_eq!(report.files, 3);
    assert!(!report.anchored_at_genesis);
    assert_eq!(report.last_seq, 34);
    assert_eq!(report.records, report.last_seq - report.first_seq + 1);
    assert_eq!(report.last_hash, writer.last_hash());

    // A crash right after rotation leaves an empty active file: the writer
    // must resume from the newest rotated file, not restart at genesis.
    drop(writer);
    std::fs::rename(&path, rotated_path(&path, 1)).unwrap();
    std::fs::write(&path, b"").unwrap();
    let mut reopened = AuditChainWriter::open_with_limits(&path, 600, 3).unwrap();
    assert_eq!(reopened.seq(), 34);
    reopened.append(&json!("after-reopen")).unwrap();
}

#[test]
fn missing_middle_rotated_file_is_detected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let mut writer = AuditChainWriter::open_with_limits(&path, 400, 5).unwrap();
    write_n(&mut writer, 12);
    assert!(rotated_path(&path, 2).exists());
    std::fs::remove_file(rotated_path(&path, 1)).unwrap();
    assert!(chain_err(&path).contains("chain broken"));
}

#[test]
fn oversized_records_are_refused() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let mut writer = AuditChainWriter::open_with_limits(&path, 200, 2).unwrap();
    let err = writer.append(&"x".repeat(500)).unwrap_err();
    assert!(matches!(err, LogError::AuditChain(_)), "{err}");
    assert_eq!(writer.seq(), 0);
}

#[cfg(unix)]
#[test]
fn audit_files_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    write_n(&mut AuditChainWriter::open(&path).unwrap(), 1);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn single_file_rotation_drops_handle_before_replace_and_continues_chain() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let mut writer = AuditChainWriter::open_with_limits(&path, 350, 1).unwrap();
    write_n(&mut writer, 10);
    assert!(!rotated_path(&path, 1).exists());
    let report = verify_audit_chain(&path).unwrap();
    assert_eq!(report.files, 1);
    assert_eq!(report.last_seq, 10);
    assert_eq!(report.last_hash, writer.last_hash());
    assert!(!report.anchored_at_genesis);
}
