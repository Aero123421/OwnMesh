//! Windows Event Log provider.
//!
//! Uses `wevtutil qe` (Windows Event Log command-line) so the crate stays
//! `forbid(unsafe_code)`. The binary is the absolute
//! `%SystemRoot%\System32\wevtutil.exe`, invoked directly with structured argv
//! (no `cmd.exe`), under the shared deadline and output cap. The channel must
//! pass [`validate_channel`]; nothing is filtered or rewritten. Official surface:
//! - Windows Event Log API overview:
//!   <https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log>
//! - wevtutil query-events:
//!   <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil>

use crate::{
    check_cursor, page_from_lines, page_limit, LogCursor, LogError, LogPage, LogProvider, LogResult,
};

/// Longest accepted channel name.
const MAX_CHANNEL_LEN: usize = 255;

/// Default provider id used by ownmeshd.
#[allow(dead_code)]
pub const DEFAULT_ID: &str = "windows_event";

/// Windows Event Log provider backed by `wevtutil`.
#[derive(Debug, Clone)]
pub struct WindowsEventLogProvider {
    id: String,
    /// Event channel / log name (e.g. `Application`, `System`).
    channel: String,
    /// Max events fetched from the OS before local cursor paging.
    fetch_cap: usize,
}

impl WindowsEventLogProvider {
    #[must_use]
    pub fn new(id: impl Into<String>, channel: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            channel: channel.into(),
            fetch_cap: 200,
        }
    }

    #[must_use]
    pub fn application() -> Self {
        Self::new(DEFAULT_ID, "Application")
    }

    #[must_use]
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// Reads events via `wevtutil`. Public for live integration tests.
    ///
    /// # Errors
    ///
    /// Returns an error when the platform does not provide Windows Event Log
    /// access or when `wevtutil` cannot query the configured channel.
    pub fn fetch_events(&self, count: usize) -> LogResult<Vec<String>> {
        validate_channel(&self.channel)?;
        #[cfg(windows)]
        {
            fetch_wevtutil(&self.channel, count)
        }
        #[cfg(not(windows))]
        {
            let _ = count;
            Err(LogError::Unavailable(
                "Windows Event Log provider is only available on Windows".into(),
            ))
        }
    }
}

impl LogProvider for WindowsEventLogProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn query(&self, cursor: Option<&LogCursor>, limit: usize) -> LogResult<LogPage> {
        let start = check_cursor(&self.id, cursor)?;
        let limit = page_limit(limit)?;
        let need = usize::try_from(start)
            .unwrap_or(usize::MAX)
            .saturating_add(limit);
        let fetch_n = need.min(self.fetch_cap);
        let events = self.fetch_events(fetch_n)?;
        Ok(page_from_lines(&self.id, &events, start, limit))
    }
}

/// Accept only plain channel names such as `Application` or
/// `Microsoft-Windows-PowerShell/Operational`. Rejected (with `Err`, never
/// rewritten): empty or over-long names, spaces, a leading `/` or `-` (would be
/// read as a wevtutil option), `..`, `\`, and anything outside `[A-Za-z0-9._/-]`.
fn validate_channel(channel: &str) -> LogResult<()> {
    let reason = if channel.is_empty() || channel.len() > MAX_CHANNEL_LEN {
        Some("must be 1-255 characters")
    } else if channel.starts_with(['/', '-']) {
        Some("must not start with '/' or '-'")
    } else if channel.contains("..") {
        Some("must not contain '..'")
    } else if !channel
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
    {
        Some("may only contain ASCII letters, digits, '-', '_', '.', '/'")
    } else {
        None
    };
    match reason {
        None => Ok(()),
        Some(reason) => Err(LogError::InvalidArgument(format!(
            "invalid event channel {channel:?}: {reason}"
        ))),
    }
}

/// `wevtutil` argv for the newest `count` events of an already-validated channel.
#[cfg(any(test, windows))]
fn wevtutil_args(channel: &str, count: usize) -> Vec<String> {
    vec![
        "qe".into(),
        channel.into(),
        format!("/c:{}", count.max(1)),
        "/rd:true".into(),
        "/f:text".into(),
    ]
}

/// Absolute `wevtutil.exe` under `system_root` (never a bare name, which
/// `CreateProcess` would also search for in the current directory).
#[cfg(any(test, windows))]
fn wevtutil_path(system_root: Option<&str>) -> std::path::PathBuf {
    let root = system_root.unwrap_or("C:\\Windows");
    std::path::PathBuf::from(format!(
        "{}\\System32\\wevtutil.exe",
        root.trim_end_matches(['/', '\\'])
    ))
}

#[cfg(windows)]
fn fetch_wevtutil(channel: &str, count: usize) -> LogResult<Vec<String>> {
    use crate::command::{run_bounded, Limits, RunError};
    let system_root = std::env::var("SystemRoot").ok();
    let mut cmd = std::process::Command::new(wevtutil_path(system_root.as_deref()));
    cmd.args(wevtutil_args(channel, count));
    let output = run_bounded(cmd, Limits::DEFAULT).map_err(|e| match e {
        RunError::NotFound => LogError::Backend("wevtutil.exe not found".into()),
        RunError::Failed(msg) => LogError::Backend(msg),
    })?;
    if !output.status.success() {
        return Err(LogError::Backend(output.failure_message("wevtutil")));
    }
    // Windows console output may be OEM/ANSI; lossy UTF-8 is acceptable for logs.
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(split_wevtutil_events(&text))
}

/// Split wevtutil text format (`Event[n]` blocks) into one string per event.
#[cfg(any(test, windows))]
fn split_wevtutil_events(text: &str) -> Vec<String> {
    let mut events = Vec::new();
    let mut current = String::new();
    for line in text.lines() {
        if line.starts_with("Event[") && !current.trim().is_empty() {
            events.push(current.trim_end().to_string());
            current.clear();
        }
        if !current.is_empty() {
            current.push('\n');
        }
        current.push_str(line);
    }
    if !current.trim().is_empty() {
        events.push(current.trim_end().to_string());
    }
    // wevtutil /rd:true returns newest first; reverse for chronological cursor paging.
    events.reverse();
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_events_and_reverse() {
        let sample = "\
Event[0]
  Log Name: Application
  Event ID: 1
Event[1]
  Log Name: Application
  Event ID: 2
";
        let events = split_wevtutil_events(sample);
        assert_eq!(events.len(), 2);
        // After reverse, older Event[1] block comes first? Wait: Event[0] is newest
        // with /rd:true, so reverse → Event[1] then Event[0].
        assert!(events[0].contains("Event[1]"));
        assert!(events[1].contains("Event[0]"));
    }

    #[test]
    fn invalid_channels_are_rejected_on_every_platform() {
        for channel in [
            "",
            "Windows PowerShell",
            "/q:*",
            "-h",
            "Application;rm",
            "Application & calc",
            "..\\x",
            "a/../b",
            "C:\\evil",
            "App\"lication",
            &"a".repeat(MAX_CHANNEL_LEN + 1),
        ] {
            let p = WindowsEventLogProvider::new(DEFAULT_ID, channel);
            let err = p.query(None, 1).unwrap_err();
            assert!(
                matches!(err, LogError::InvalidArgument(_)),
                "{channel:?}: {err}"
            );
        }
        for channel in [
            "Application",
            "System",
            "Microsoft-Windows-PowerShell/Operational",
            "Microsoft-Windows-Sysmon/Operational",
        ] {
            validate_channel(channel).unwrap();
        }
    }

    #[test]
    fn wevtutil_is_invoked_directly_with_structured_args() {
        assert_eq!(
            wevtutil_args("System", 5),
            ["qe", "System", "/c:5", "/rd:true", "/f:text"]
        );
        assert_eq!(
            wevtutil_path(Some("D:\\Win\\")),
            std::path::PathBuf::from("D:\\Win\\System32\\wevtutil.exe")
        );
        assert_eq!(
            wevtutil_path(None),
            std::path::PathBuf::from("C:\\Windows\\System32\\wevtutil.exe")
        );
    }

    #[test]
    fn zero_limit_is_rejected() {
        let p = WindowsEventLogProvider::application();
        assert!(matches!(
            p.query(None, 0).unwrap_err(),
            LogError::InvalidArgument(_)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_event_log_live_query() {
        let p = WindowsEventLogProvider::application();
        let page = p
            .query(None, 3)
            .expect("Application log must be readable via wevtutil on this host");
        assert!(
            !page.lines.is_empty(),
            "expected at least one Application event"
        );
        assert!(page.lines.len() <= 3);
        for line in &page.lines {
            assert!(
                line.text.contains("Event[") || line.text.contains("Log Name"),
                "unexpected event text: {}",
                &line.text[..line.text.len().min(80)]
            );
            assert_eq!(line.cursor_after.provider, DEFAULT_ID);
        }
        // Cursor continuation must not panic and must advance.
        if let Some(cur) = &page.next_cursor {
            let page2 = p.query(Some(cur), 2).unwrap();
            assert!(page2.lines.len() <= 2);
            if !page2.lines.is_empty() && !page.lines.is_empty() {
                assert_ne!(page2.lines[0].text, page.lines[0].text);
            }
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn windows_event_unavailable_off_windows() {
        let p = WindowsEventLogProvider::application();
        let err = p.query(None, 1).unwrap_err();
        assert!(matches!(err, LogError::Unavailable(_)));
    }
}
