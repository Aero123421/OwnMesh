use super::*;

fn entry(ts: u64) -> JournalEntry {
    JournalEntry {
        realtime_us: ts,
        text: format!("e{ts}"),
    }
}

fn entries(ts: &[u64]) -> Vec<JournalEntry> {
    ts.iter().copied().map(entry).collect()
}

#[test]
fn provider_id_stable() {
    let p = JournaldLogProvider::system();
    assert_eq!(p.id(), DEFAULT_ID);
    assert_eq!(JournaldLogProvider::is_native(), cfg!(target_os = "linux"));
}

#[test]
fn invalid_units_fail_closed_on_every_platform() {
    for unit in [
        "",
        "-n",
        "--since=1970",
        "ssh d",
        "sshd;rm",
        "*.service",
        "ssh?.service",
        "a/b.service",
        &"a".repeat(MAX_UNIT_LEN + 1),
    ] {
        let p = JournaldLogProvider::new(DEFAULT_ID, Some(unit.to_string()));
        let err = p.query(None, 1).unwrap_err();
        assert!(
            matches!(err, LogError::InvalidArgument(_)),
            "{unit:?}: {err}"
        );
    }
    for unit in [
        "sshd.service",
        "user@1000.service",
        "dev-disk-by\\x2duuid-1.device",
        "systemd-journald",
    ] {
        validate_unit(unit).unwrap();
    }
}

#[test]
fn zero_limit_is_rejected() {
    let p = JournaldLogProvider::system();
    assert!(matches!(
        p.query(None, 0).unwrap_err(),
        LogError::InvalidArgument(_)
    ));
}

#[test]
fn args_resume_inclusively_after_the_cursor_timestamp() {
    let args = journalctl_args(Some("sshd.service"), Some(0xff), 10);
    assert_eq!(
        args,
        [
            "--no-pager",
            "--quiet",
            "--output=json",
            "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_PID",
            "--lines=10",
            "--unit=sshd.service",
            "--cursor=t=100",
        ]
    );
    let tail = journalctl_args(None, None, 3);
    assert!(tail.iter().all(|a| !a.starts_with("--cursor")));
}

#[test]
fn parses_string_byte_array_and_missing_messages() {
    let out = br#"{"__REALTIME_TIMESTAMP":"1796043002213540","SYSLOG_IDENTIFIER":"sshd","_PID":"42","MESSAGE":"Accepted password=hunter2"}
{"__REALTIME_TIMESTAMP":"1796043002213541","_COMM":"kernel","MESSAGE":[104,105,255]}
{"__REALTIME_TIMESTAMP":"1796043002213542","MESSAGE":null}
"#;
    let parsed = parse_journal_json(out).unwrap();
    assert_eq!(
        parsed[0].text,
        "2026-11-30T12:50:02.213540Z sshd[42]: Accepted password=hunter2"
    );
    assert_eq!(
        parsed[1].text,
        "2026-11-30T12:50:02.213541Z kernel: hi\u{FFFD}"
    );
    assert_eq!(parsed[2].text, "2026-11-30T12:50:02.213542Z -: ");
    // Redaction happens when the page is built, like every other provider.
    let page = build_page("journald", &parsed, true);
    assert!(page.lines[0].text.ends_with("password=[REDACTED]"));
}

#[test]
fn malformed_records_fail_closed() {
    assert!(parse_journal_json(b"not json\n").is_err());
    assert!(parse_journal_json(br#"{"MESSAGE":"no timestamp"}"#).is_err());
    assert!(parse_journal_json(b"\n\n").unwrap().is_empty());
}

#[test]
fn page_ends_on_a_timestamp_boundary() {
    // limit 3 would split the run of 7s: trim back to the run start.
    assert_eq!(
        page_end(&entries(&[5, 6, 7, 7, 8]), 3, true).unwrap(),
        (2, false)
    );
    // The run starts the page: extend to the end of the run.
    assert_eq!(
        page_end(&entries(&[7, 7, 7, 8]), 2, true).unwrap(),
        (3, false)
    );
    // No tie at the boundary.
    assert_eq!(
        page_end(&entries(&[1, 2, 3, 4]), 2, false).unwrap(),
        (2, false)
    );
    // Everything fits and journalctl ran out: exhausted.
    assert_eq!(page_end(&entries(&[1, 2]), 5, true).unwrap(), (2, true));
    // A run that fills the whole fetch cannot be paged safely.
    assert!(page_end(&entries(&[9, 9, 9]), 1, false).is_err());
    assert_eq!(page_end(&[], 5, true).unwrap(), (0, true));
}

#[test]
fn mid_run_cursors_replay_the_run() {
    let page = build_page("journald", &entries(&[5, 7, 7]), false);
    let offsets: Vec<u64> = page.lines.iter().map(|l| l.cursor_after.offset).collect();
    assert_eq!(offsets, [5, 6, 7]);
    assert_eq!(page.next_cursor.unwrap().offset, 7);
}

#[test]
fn formats_utc_micros() {
    assert_eq!(format_utc_micros(0), "1970-01-01T00:00:00.000000Z");
    assert_eq!(
        format_utc_micros(951_782_400_000_001),
        "2000-02-29T00:00:00.000001Z"
    );
}

#[cfg(not(target_os = "linux"))]
#[test]
fn journald_unavailable_off_linux() {
    let p = JournaldLogProvider::system();
    let err = p.query(None, 1).unwrap_err();
    assert!(matches!(err, LogError::Unavailable(_)), "{err}");
}

/// Live journal when present: the tail page then a resumed page must move
/// strictly forward in time. Container CI without a journal returns Backend.
#[cfg(target_os = "linux")]
#[test]
fn journald_live_or_backend_error() {
    let p = JournaldLogProvider::system();
    let page = match p.query(None, 3) {
        Ok(page) => page,
        Err(LogError::Backend(_)) => return,
        Err(e) => panic!("unexpected: {e}"),
    };
    assert!(page.lines.len() <= 3);
    let Some(cursor) = page.next_cursor else {
        return;
    };
    let last_tail_text = &page.lines.last().unwrap().text;
    let next = p.query(Some(&cursor), 5).unwrap();
    for line in &next.lines {
        assert!(line.cursor_after.offset >= cursor.offset, "{line:?}");
        assert_ne!(&line.text, last_tail_text, "resume re-emitted the tail");
    }
}
