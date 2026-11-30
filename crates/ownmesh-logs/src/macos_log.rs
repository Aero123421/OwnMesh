//! macOS unified logging provider.
//!
//! Runs `/usr/bin/log show --style ndjson --last <window>` by absolute path,
//! with fixed argv (no shell, no caller-supplied predicate) under the shared
//! deadline and output cap. `--last` bounds the scan; without it `log show`
//! walks the whole archive. The cursor is a line offset into the newest
//! `fetch_cap` entries of that window (same snapshot paging as Docker).
//! Off macOS, queries report `Unavailable`.
//!
//! Reference: `log(1)` (`man log`, section "show").

#[cfg(any(test, target_os = "macos"))]
use crate::page_from_lines;
use crate::{check_cursor, page_limit, LogCursor, LogError, LogPage, LogProvider, LogResult};

/// Default provider id.
pub const DEFAULT_ID: &str = "macos_log";

/// Time window passed to `log show --last`.
#[cfg(any(test, target_os = "macos"))]
const WINDOW: &str = "1m";

/// macOS `log show` provider.
#[derive(Debug, Clone)]
pub struct MacosLogProvider {
    id: String,
    fetch_cap: usize,
}

impl MacosLogProvider {
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            fetch_cap: 200,
        }
    }

    /// Whether this build can read the unified log.
    #[must_use]
    pub fn is_native() -> bool {
        cfg!(target_os = "macos")
    }
}

impl Default for MacosLogProvider {
    fn default() -> Self {
        Self::new(DEFAULT_ID)
    }
}

impl LogProvider for MacosLogProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn query(&self, cursor: Option<&LogCursor>, limit: usize) -> LogResult<LogPage> {
        let start = check_cursor(&self.id, cursor)?;
        let limit = page_limit(limit)?;
        #[cfg(target_os = "macos")]
        {
            let mut entries = parse_ndjson(&run_log_show()?)?;
            let keep_from = entries.len().saturating_sub(self.fetch_cap);
            entries.drain(..keep_from);
            Ok(page_from_lines(&self.id, &entries, start, limit))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (start, limit, self.fetch_cap);
            Err(LogError::Unavailable(
                "macOS unified log provider is only available on macOS".into(),
            ))
        }
    }
}

#[cfg(any(test, target_os = "macos"))]
fn log_show_args() -> [&'static str; 5] {
    ["show", "--style", "ndjson", "--last", WINDOW]
}

#[cfg(target_os = "macos")]
fn run_log_show() -> LogResult<Vec<u8>> {
    use crate::command::{run_bounded, Limits, RunError};
    let mut cmd = std::process::Command::new("/usr/bin/log");
    cmd.args(log_show_args());
    let output = run_bounded(cmd, Limits::DEFAULT).map_err(|e| match e {
        RunError::NotFound => LogError::Unavailable("/usr/bin/log not found".into()),
        RunError::Failed(msg) => LogError::Backend(msg),
    })?;
    if !output.status.success() {
        return Err(LogError::Backend(output.failure_message("log show")));
    }
    Ok(output.stdout)
}

/// One display line per `eventMessage` record. Non-JSON lines (banners) and
/// records without `eventMessage` (summaries) are skipped; a line that starts
/// like JSON but does not parse fails closed.
#[cfg(any(test, target_os = "macos"))]
fn parse_ndjson(stdout: &[u8]) -> LogResult<Vec<String>> {
    let text = String::from_utf8_lossy(stdout);
    let mut entries = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| l.starts_with('{')) {
        let record: serde_json::Value = serde_json::from_str(line)
            .map_err(|e| LogError::Backend(format!("unparseable log record: {e}")))?;
        let Some(message) = record.get("eventMessage").and_then(|v| v.as_str()) else {
            continue;
        };
        let str_field = |key: &str| record.get(key).and_then(|v| v.as_str()).unwrap_or("");
        let process = str_field("processImagePath")
            .rsplit('/')
            .next()
            .filter(|p| !p.is_empty())
            .unwrap_or("-");
        let pid = record
            .get("processID")
            .and_then(serde_json::Value::as_u64)
            .map_or_else(String::new, |p| format!("[{p}]"));
        entries.push(format!(
            "{} {process}{pid} <{}>: {message}",
            str_field("timestamp"),
            str_field("messageType")
        ));
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argv_is_fixed_and_time_bounded() {
        assert_eq!(
            log_show_args(),
            ["show", "--style", "ndjson", "--last", WINDOW]
        );
    }

    #[test]
    fn parses_ndjson_records() {
        let out = br#"Filtering the log data using "..."
{"timestamp":"2026-11-30 12:00:00.123456+0000","processImagePath":"/usr/libexec/sshd-session","processID":42,"messageType":"Default","eventMessage":"Accepted token=abc"}
{"timestamp":"2026-11-30 12:00:01.000000+0000","eventMessage":"bare"}
{"count":2,"finished":1}
"#;
        let entries = parse_ndjson(out).unwrap();
        assert_eq!(
            entries,
            [
                "2026-11-30 12:00:00.123456+0000 sshd-session[42] <Default>: Accepted token=abc",
                "2026-11-30 12:00:01.000000+0000 - <>: bare",
            ]
        );
        let page = page_from_lines(DEFAULT_ID, &entries, 0, 10);
        assert!(page.lines[0].text.ends_with("token=[REDACTED]"));
    }

    #[test]
    fn malformed_json_fails_closed() {
        assert!(parse_ndjson(b"{not json\n").is_err());
    }

    #[test]
    fn zero_limit_is_rejected() {
        assert!(matches!(
            MacosLogProvider::default().query(None, 0).unwrap_err(),
            LogError::InvalidArgument(_)
        ));
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn unavailable_off_macos() {
        let err = MacosLogProvider::default().query(None, 1).unwrap_err();
        assert!(matches!(err, LogError::Unavailable(_)), "{err}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_query_or_backend_error() {
        match MacosLogProvider::default().query(None, 3) {
            Ok(page) => assert!(page.lines.len() <= 3),
            Err(LogError::Backend(_)) => {}
            Err(e) => panic!("unexpected: {e}"),
        }
    }
}
