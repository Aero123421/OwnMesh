# ownmesh-logs

Log providers and cursor-based queries sharing one contract:

`LogCursor { provider, offset }` + `limit` → `LogPage { lines, next_cursor, exhausted }`.

`limit` must be at least 1 and is clamped to `MAX_PAGE_LINES` (1000). The
cursor `offset` is opaque; its meaning depends on the provider (see below).

## Built-in providers

| Id | Backend | Cursor `offset` | Availability |
|---|---|---|---|
| file / audit | local file, `O_NOFOLLOW \| O_NONBLOCK`, regular files only | byte offset + file-identity fingerprint | all OS |
| process | process stdout/stderr spool file (file provider) | as file | all OS |
| windows_event | `%SystemRoot%\System32\wevtutil.exe qe <channel> …` | event index in fetched tail | Windows |
| journald | `journalctl -o json` | `__REALTIME_TIMESTAMP` (µs) of last entry | Linux; Unavailable stub elsewhere |
| macos_log | `/usr/bin/log show --style ndjson --last 1m` | line index in fetched window | macOS |
| docker | `docker logs` / `podman logs` | line index in fetched tail | all OS when runtime present |

### Safety properties

- **No shell.** Every backend runs from a fixed binary with structured argv,
  under a 15 s deadline and a 16 MiB per-stream output cap (`command.rs`).
- **Fail-closed inputs.** Invalid Windows channels, systemd units, and
  container names return `LogError::InvalidArgument`; they are never filtered
  into a different value. Container names follow `--`.
- **Sanitized output.** Every line, and every stderr excerpt in an error, goes
  through `sanitize_log_text`: ANSI/VT escapes are removed, other control and
  bidi characters become U+FFFD, and secret values (`password=…`,
  `"token": …`, `Authorization: Bearer …`, URL passwords, JWTs, common API-key
  prefixes) become `[REDACTED]`.
- **File provider.** Lines are capped at 64 KiB and pages at 1 MiB; cursors
  are exact byte offsets (CRLF and invalid UTF-8 safe). A cursor for a file
  that was truncated, or (on Unix) replaced at the same path, fails with
  `InvalidCursor`. Restart without a cursor.
- **journald.** The first page is the newest `limit` entries. Later pages
  resume with `--cursor=t=<offset+1>` and never end inside a run of equal
  timestamps, so paging neither repeats nor skips tied entries.

## Audit chain

`AuditChainWriter` appends hash-chained JSONL records
(`hash = SHA-256(domain, seq, ts_ms, prev, event)`) with `fsync` per record and
rotation at 10 MiB, keeping 5 files in total. `verify_audit_chain` checks every
hash and the `seq`/`prev` links across rotated files. Once old files are pruned,
it anchors on the first surviving record. Reopening resumes the chain from the
last verified record; a torn or corrupt tail fails closed.

SHA-256 is implemented in-crate (pinned to NIST vectors) because the crate
cannot take a new dependency without a `Cargo.lock` change.

## References

- Windows Event Log: https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log
- wevtutil: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil
- sd-journal: https://www.freedesktop.org/software/systemd/man/latest/sd-journal.html
- journalctl(1): https://www.man7.org/linux/man-pages/man1/journalctl.1.html
- log(1) on macOS: `man log`
