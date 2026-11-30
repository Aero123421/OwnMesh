use super::*;
use crate::MAX_PAGE_LINES;
use tempfile::tempdir;

fn texts(page: &LogPage) -> Vec<&str> {
    page.lines.iter().map(|l| l.text.as_str()).collect()
}

fn byte_offset(cursor: &LogCursor) -> u64 {
    unpack_cursor(cursor.offset).unwrap().1
}

#[test]
fn crlf_and_invalid_utf8_keep_exact_byte_cursors() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, b"a\r\n\xff\xfe\nccc").unwrap();
    let p = FileLogProvider::new("app", &path);

    let first = p.query(None, 1).unwrap();
    assert_eq!(texts(&first), ["a"]);
    assert_eq!(byte_offset(first.next_cursor.as_ref().unwrap()), 3);
    assert!(!first.exhausted);

    let rest = p.query(first.next_cursor.as_ref(), 10).unwrap();
    assert_eq!(texts(&rest), ["\u{FFFD}\u{FFFD}", "ccc"]);
    assert_eq!(byte_offset(rest.next_cursor.as_ref().unwrap()), 9);
    assert!(rest.exhausted);
}

#[test]
fn zero_limit_is_rejected_and_large_limits_clamp() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    let body = "line\n".repeat(MAX_PAGE_LINES + 5);
    std::fs::write(&path, body).unwrap();
    let p = FileLogProvider::new("app", &path);
    assert!(matches!(
        p.query(None, 0).unwrap_err(),
        LogError::InvalidArgument(_)
    ));
    let page = p.query(None, usize::MAX).unwrap();
    assert_eq!(page.lines.len(), MAX_PAGE_LINES);
    assert!(!page.exhausted);
}

#[test]
fn long_lines_are_truncated_without_breaking_the_cursor() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    let mut body = vec![b'x'; MAX_LINE_BYTES + 100];
    body.extend_from_slice(b"\nnext\n");
    std::fs::write(&path, &body).unwrap();
    let p = FileLogProvider::new("app", &path);

    let first = p.query(None, 1).unwrap();
    let text = &first.lines[0].text;
    assert!(text.ends_with(TRUNCATED_MARKER));
    assert_eq!(text.len(), MAX_LINE_BYTES + TRUNCATED_MARKER.len());
    let second = p.query(first.next_cursor.as_ref(), 1).unwrap();
    assert_eq!(texts(&second), ["next"]);
}

#[test]
fn page_byte_cap_ends_the_page_early() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    let line = "y".repeat(MAX_LINE_BYTES - 1) + "\n";
    std::fs::write(&path, line.repeat(MAX_PAGE_BYTES / MAX_LINE_BYTES + 4)).unwrap();
    let p = FileLogProvider::new("app", &path);
    let page = p.query(None, 100).unwrap();
    assert_eq!(page.lines.len(), MAX_PAGE_BYTES / (MAX_LINE_BYTES - 1) + 1);
    assert!(!page.exhausted);
}

#[test]
fn truncated_file_invalidates_the_cursor() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, b"one\ntwo\n").unwrap();
    let p = FileLogProvider::new("app", &path);
    let page = p.query(None, 2).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(0)
        .unwrap();
    let err = p.query(page.next_cursor.as_ref(), 5).unwrap_err();
    assert!(matches!(err, LogError::InvalidCursor(_)), "{err}");
}

#[cfg(unix)]
#[test]
fn replaced_file_invalidates_the_cursor_even_when_long_enough() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, b"one\n").unwrap();
    let p = FileLogProvider::new("app", &path);
    let page = p.query(None, 1).unwrap();
    // logrotate-style: move the old file away, create a new one at the path.
    std::fs::rename(&path, dir.path().join("app.log.1")).unwrap();
    std::fs::write(&path, b"fresh-1\nfresh-2\n").unwrap();
    let err = p.query(page.next_cursor.as_ref(), 5).unwrap_err();
    assert!(matches!(err, LogError::InvalidCursor(_)), "{err}");
    // Restarting without a cursor reads the new file from the top.
    assert_eq!(texts(&p.query(None, 5).unwrap()), ["fresh-1", "fresh-2"]);
}

#[test]
fn out_of_range_cursor_is_rejected() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, b"one\n").unwrap();
    let p = FileLogProvider::new("app", &path);
    let cursor = LogCursor {
        provider: "app".into(),
        offset: u64::MAX,
    };
    let err = p.query(Some(&cursor), 1).unwrap_err();
    assert!(matches!(err, LogError::InvalidCursor(_)), "{err}");
}

#[test]
fn directory_is_not_a_log_file() {
    let dir = tempdir().unwrap();
    let p = FileLogProvider::new("app", dir.path());
    assert!(p.query(None, 1).is_err());
}

#[test]
fn missing_file_is_an_empty_exhausted_page() {
    let dir = tempdir().unwrap();
    let p = FileLogProvider::new("app", dir.path().join("absent.log"));
    let page = p.query(None, 1).unwrap();
    assert!(page.lines.is_empty() && page.exhausted);
}

#[cfg(unix)]
#[test]
fn nofollow_and_fifo_are_refused() {
    let dir = tempdir().unwrap();
    let target = dir.path().join("real.log");
    std::fs::write(&target, b"secret\n").unwrap();
    let link = dir.path().join("link.log");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let err = FileLogProvider::new("app", &link)
        .query(None, 1)
        .unwrap_err();
    assert!(matches!(err, LogError::InvalidArgument(_)), "{err}");

    // The flag alone must refuse a symlink, independent of the lstat pre-check.
    let mut options = OpenOptions::new();
    options.read(true);
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, nofollow_nonblock_flags());
    assert!(options.open(&link).is_err(), "O_NOFOLLOW value is wrong");

    // Opening a FIFO with no writer would block forever without O_NONBLOCK.
    let fifo = dir.path().join("pipe.log");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    let err = FileLogProvider::new("app", &fifo)
        .query(None, 1)
        .unwrap_err();
    assert!(matches!(err, LogError::InvalidArgument(_)), "{err}");
}

#[test]
fn lines_are_sanitized() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("app.log");
    std::fs::write(&path, b"\x1b[31mlogin\x1b[0m password=hunter2\n").unwrap();
    let page = FileLogProvider::new("app", &path).query(None, 1).unwrap();
    assert_eq!(texts(&page), ["login password=[REDACTED]"]);
}
