//! systemd journal (journald) provider.
//!
//! On Linux this runs `journalctl -o json` without a shell, under the shared
//! deadline and output cap. Off Linux a stub is registered so cfg-gated wiring
//! tests stay green.
//!
//! Cursor: `offset` is the `__REALTIME_TIMESTAMP` (µs) of the last returned
//! entry. Without a cursor the newest `limit` entries are returned. With one,
//! the next page starts at `--cursor=t=<offset+1>` (a timestamp-only journal
//! cursor). The inclusive `--cursor` at `offset+1` is used instead of
//! `--after-cursor=t=<offset>`: the latter re-emits entries that share the last
//! timestamp, and ties are common. Pages therefore end only on a timestamp
//! boundary, so resuming after the last timestamp never skips a tied entry.
//!
//! Official references:
//! - sd-journal API: <https://www.freedesktop.org/software/systemd/man/latest/sd-journal.html>
//! - journalctl(1): <https://www.man7.org/linux/man-pages/man1/journalctl.1.html>

use crate::{check_cursor, page_limit, LogCursor, LogError, LogPage, LogProvider, LogResult};

/// Default provider id used by ownmeshd.
#[allow(dead_code)]
pub const DEFAULT_ID: &str = "journald";

/// Longest accepted unit name (systemd's own limit is 255).
const MAX_UNIT_LEN: usize = 255;
/// Extra entries fetched past `limit` so a page can end on a timestamp boundary.
#[cfg(target_os = "linux")]
const TIE_SLACK: usize = 32;

/// journald / systemd journal provider.
#[derive(Debug, Clone)]
pub struct JournaldLogProvider {
    id: String,
    /// Optional systemd unit filter (`--unit=`).
    unit: Option<String>,
}

impl JournaldLogProvider {
    #[must_use]
    pub fn new(id: impl Into<String>, unit: Option<String>) -> Self {
        Self {
            id: id.into(),
            unit,
        }
    }

    #[must_use]
    pub fn system() -> Self {
        Self::new(DEFAULT_ID, None)
    }

    #[must_use]
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Whether this build can talk to a real journald.
    #[must_use]
    pub fn is_native() -> bool {
        cfg!(target_os = "linux")
    }
}

impl LogProvider for JournaldLogProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn query(&self, cursor: Option<&LogCursor>, limit: usize) -> LogResult<LogPage> {
        let resume_after = check_cursor(&self.id, cursor)?;
        let limit = page_limit(limit)?;
        if let Some(unit) = &self.unit {
            validate_unit(unit)?;
        }
        #[cfg(target_os = "linux")]
        {
            let resume_after = (resume_after != 0).then_some(resume_after);
            let requested = if resume_after.is_some() {
                limit + TIE_SLACK + 1
            } else {
                limit
            };
            let args = journalctl_args(self.unit.as_deref(), resume_after, requested);
            let entries = parse_journal_json(&run_journalctl(&args)?)?;
            let (end, exhausted) = if resume_after.is_some() {
                page_end(&entries, limit, entries.len() < requested)?
            } else {
                // Tail page: it ends at the newest entry, so nothing follows yet.
                (entries.len(), true)
            };
            Ok(build_page(&self.id, &entries[..end], exhausted))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (resume_after, limit);
            Err(LogError::Unavailable(
                "journald provider requires Linux (systemd journal)".into(),
            ))
        }
    }
}

/// Accept systemd unit names (`sshd.service`, `user@1000.service`,
/// `dev-disk-by\x2duuid-1.device`). Rejected with `Err`, never rewritten:
/// empty or over-long names, a leading `-` (option injection), glob
/// characters, whitespace, and anything outside `[A-Za-z0-9:_.@\-\\]`.
fn validate_unit(unit: &str) -> LogResult<()> {
    let charset_ok = unit
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '.' | '@' | '-' | '\\'));
    if !unit.is_empty() && unit.len() <= MAX_UNIT_LEN && !unit.starts_with('-') && charset_ok {
        Ok(())
    } else {
        Err(LogError::InvalidArgument(format!(
            "invalid systemd unit {unit:?}"
        )))
    }
}

#[cfg(any(test, target_os = "linux"))]
fn journalctl_args(unit: Option<&str>, resume_after: Option<u64>, count: usize) -> Vec<String> {
    let mut args = vec![
        "--no-pager".to_string(),
        "--quiet".into(),
        "--output=json".into(),
        "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM,_PID".into(),
        format!("--lines={}", count.max(1)),
    ];
    if let Some(unit) = unit {
        args.push(format!("--unit={unit}"));
    }
    if let Some(after) = resume_after {
        args.push(format!("--cursor=t={:x}", after.saturating_add(1)));
    }
    args
}

#[cfg(target_os = "linux")]
fn run_journalctl(args: &[String]) -> LogResult<Vec<u8>> {
    use crate::command::{run_bounded, Limits, RunError};
    let mut cmd = std::process::Command::new("journalctl");
    cmd.args(args);
    // A missing journalctl stays a Backend error: on Linux it is expected.
    let output = run_bounded(cmd, Limits::DEFAULT).map_err(|e| match e {
        RunError::NotFound => LogError::Backend("journalctl not found".into()),
        RunError::Failed(msg) => LogError::Backend(msg),
    })?;
    if !output.status.success() {
        return Err(LogError::Backend(output.failure_message("journalctl")));
    }
    Ok(output.stdout)
}

#[cfg(any(test, target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
struct JournalEntry {
    realtime_us: u64,
    text: String,
}

#[cfg(any(test, target_os = "linux"))]
fn parse_journal_json(stdout: &[u8]) -> LogResult<Vec<JournalEntry>> {
    let text = String::from_utf8_lossy(stdout);
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let record: serde_json::Value = serde_json::from_str(line)
                .map_err(|e| LogError::Backend(format!("unparseable journal record: {e}")))?;
            let realtime_us = record
                .get("__REALTIME_TIMESTAMP")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| {
                    LogError::Backend("journal record without __REALTIME_TIMESTAMP".into())
                })?;
            let ident = field_text(&record, "SYSLOG_IDENTIFIER")
                .or_else(|| field_text(&record, "_COMM"))
                .unwrap_or_else(|| "-".into());
            let pid = field_text(&record, "_PID").map_or_else(String::new, |p| format!("[{p}]"));
            let message = field_text(&record, "MESSAGE").unwrap_or_default();
            Ok(JournalEntry {
                realtime_us,
                text: format!("{} {ident}{pid}: {message}", format_utc_micros(realtime_us)),
            })
        })
        .collect()
}

#[cfg(any(test, target_os = "linux"))]
/// journalctl JSON field: a string, a byte array (non-UTF-8 payload), an array
/// of either (repeated field), or null.
fn field_text(record: &serde_json::Value, key: &str) -> Option<String> {
    fn one(value: &serde_json::Value) -> Option<String> {
        match value {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Array(items) if items.iter().all(serde_json::Value::is_u64) => {
                let bytes: Vec<u8> = items
                    .iter()
                    .filter_map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok()))
                    .collect();
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            _ => None,
        }
    }
    let value = record.get(key)?;
    one(value).or_else(|| match value {
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().filter_map(one).collect();
            (!parts.is_empty()).then(|| parts.join(" "))
        }
        _ => None,
    })
}

/// Choose how many of `entries` (fetched after a cursor) form the page.
///
/// The page never ends inside a run of equal timestamps: it is trimmed back to
/// the run start, or, when the run starts the page, extended to its end.
#[cfg(any(test, target_os = "linux"))]
fn page_end(
    entries: &[JournalEntry],
    limit: usize,
    source_exhausted: bool,
) -> LogResult<(usize, bool)> {
    let len = entries.len();
    let mut end = limit.min(len);
    if end > 0 && end < len && entries[end].realtime_us == entries[end - 1].realtime_us {
        let run_ts = entries[end - 1].realtime_us;
        let run_start = entries[..end]
            .iter()
            .rposition(|e| e.realtime_us != run_ts)
            .map_or(0, |i| i + 1);
        if run_start > 0 {
            end = run_start;
        } else {
            end = entries
                .iter()
                .position(|e| e.realtime_us != run_ts)
                .unwrap_or(len);
            if end == len && !source_exhausted {
                return Err(LogError::Backend(format!(
                    "more than {len} journal entries share one timestamp"
                )));
            }
        }
    }
    Ok((end, end == len && source_exhausted))
}

#[cfg(any(test, target_os = "linux"))]
fn build_page(id: &str, entries: &[JournalEntry], exhausted: bool) -> LogPage {
    let lines: Vec<_> = entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            // Resuming from inside a timestamp run must replay the run, not
            // skip the rest of it.
            let mid_run = entries
                .get(i + 1)
                .is_some_and(|next| next.realtime_us == entry.realtime_us);
            let resume = if mid_run {
                entry.realtime_us.saturating_sub(1)
            } else {
                entry.realtime_us
            };
            crate::log_line(id, i as u64 + 1, &entry.text, resume)
        })
        .collect();
    let next_cursor = lines.last().map(|l| l.cursor_after.clone());
    LogPage {
        lines,
        next_cursor,
        exhausted,
    }
}

#[cfg(any(test, target_os = "linux"))]
/// `YYYY-MM-DDTHH:MM:SS.ffffffZ` for microseconds since the Unix epoch.
fn format_utc_micros(us: u64) -> String {
    let secs = us / 1_000_000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Howard Hinnant's civil_from_days, for days >= 0.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        us % 1_000_000
    )
}

#[cfg(test)]
#[path = "journald_tests.rs"]
mod tests;
