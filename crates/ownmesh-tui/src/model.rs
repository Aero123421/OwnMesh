//! Typed, sanitized domain rows. Every text field is a [`SafeText`]; the
//! parsers that build these live at the boundary in `worker::parse`.

use crate::i18n::Lang;
use crate::sanitize::SafeText;
use ownmesh_policy::AccessPreset;

/// `daemon.status` reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonInfo {
    pub version: SafeText,
    pub pid: u32,
    pub state: SafeText,
    pub endpoint: SafeText,
    pub uptime_secs: u64,
}

/// Approval lifecycle as reported by the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Other,
}

impl ApprovalStatus {
    #[must_use]
    pub fn from_wire(state: &str) -> Self {
        match state.trim().to_ascii_lowercase().as_str() {
            "pending" => Self::Pending,
            "approved" | "executed" | "completed" => Self::Approved,
            "denied" | "rejected" | "bridge_denied" => Self::Denied,
            "expired" | "timed_out" => Self::Expired,
            _ => Self::Other,
        }
    }
}

/// One approval request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRow {
    pub id: SafeText,
    /// Exact id handed to the CLI; `None` when the raw id is not a plain
    /// token, which makes the row display-only (fail closed).
    pub exact_id: Option<String>,
    pub capability: SafeText,
    pub status: ApprovalStatus,
    pub state: SafeText,
    pub reason: SafeText,
    pub created_at: Option<i64>,
    pub decided_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub requester: SafeText,
    pub rule: Option<SafeText>,
}

/// One PTY or process session visible to this client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    pub id: SafeText,
    pub kind: SafeText,
    pub state: SafeText,
    pub title: SafeText,
    pub size: Option<(u16, u16)>,
    pub cwd: Option<SafeText>,
    pub workspace: Option<SafeText>,
    pub host_pid: Option<u32>,
}

/// One registered workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceRow {
    pub id: SafeText,
    pub label: Option<SafeText>,
    pub root: SafeText,
    pub generation: Option<u64>,
}

/// Workspace snapshot facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WorkspaceMeta {
    pub enforced: Option<bool>,
}

/// One transfer plan visible to this client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferRow {
    pub plan_id: SafeText,
    pub source: SafeText,
    pub destination: SafeText,
    pub size_bytes: Option<u64>,
    pub sha256: Option<SafeText>,
    pub state: Option<SafeText>,
    pub received: u64,
}

/// One control-plane device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRow {
    pub id: SafeText,
    pub name: Option<SafeText>,
    pub enrollment: Option<SafeText>,
    pub connection: Option<SafeText>,
    pub version: Option<SafeText>,
    pub last_seen: Option<SafeText>,
}

/// Device snapshot facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DeviceMeta {
    pub truncated: bool,
    /// The server rotated the refresh token and persisting it failed (#333).
    pub token_not_saved: bool,
}

/// Doctor check level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckLevel {
    Pass,
    Warn,
    Fail,
}

/// One doctor check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckRow {
    pub id: SafeText,
    pub level: CheckLevel,
    pub message: SafeText,
    pub detail: Option<SafeText>,
}

/// Overall doctor verdict, derived from the checks actually returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DoctorVerdict {
    #[default]
    Healthy,
    Warnings,
    Errors,
}

/// Persisted preferences read from `config.toml` + `policy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsBaseline {
    pub lang: Lang,
    pub preset: AccessPreset,
    pub custom_rules: usize,
    pub delegate_remote_mcp: bool,
}

/// Local, non-secret readiness observations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSnapshot {
    /// Validated active control-plane base URL.
    pub server_url: Option<String>,
    pub account_present: bool,
    pub device_id: Option<SafeText>,
    pub service_installed: bool,
    /// Unreadable config/policy is an error, never silently defaulted.
    pub settings: Result<SettingsBaseline, SafeText>,
}

/// One ancestor-directory custody finding, pre-rendered off the UI thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyFinding {
    pub layout: SafeText,
    pub path: SafeText,
    pub mode: u32,
    pub uid: u32,
    /// Group/other-writable and owned by this user, so the TUI may fix it.
    pub owned_replaceable: bool,
    pub remediation: SafeText,
}

/// Which repair the custody prompt can offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyPrompt {
    Unknown,
    OwnedOnly,
    OwnedAndOther,
    OthersOnly,
}

impl CustodyPrompt {
    #[must_use]
    pub fn for_findings(findings: &[CustodyFinding]) -> Self {
        if findings.is_empty() {
            return Self::Unknown;
        }
        let owned = findings.iter().any(|f| f.owned_replaceable);
        let other = findings.iter().any(|f| !f.owned_replaceable);
        match (owned, other) {
            (true, false) => Self::OwnedOnly,
            (true, true) => Self::OwnedAndOther,
            (false, _) => Self::OthersOnly,
        }
    }

    #[must_use]
    pub fn can_repair(self) -> bool {
        matches!(self, Self::OwnedOnly | Self::OwnedAndOther)
    }
}

/// `YYYY-MM-DD HH:MM:SSZ` for a Unix timestamp; out-of-range values stay raw.
#[must_use]
pub fn utc_timestamp(secs: i64) -> String {
    const MAX: i64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    if !(0..=MAX).contains(&secs) {
        return secs.to_string();
    }
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// Human byte size (`1.5 MiB`).
#[must_use]
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut unit = 0;
    let mut whole = bytes;
    let mut tenths = 0;
    while whole >= 1_024 && unit + 1 < UNITS.len() {
        tenths = (whole % 1_024) * 10 / 1_024;
        whole /= 1_024;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{whole}.{tenths} {}", UNITS[unit])
    }
}

/// Compact uptime (`2d 3h`, `4h 5m`, `6m 7s`).
#[must_use]
pub fn human_duration(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86_400,
        secs % 86_400 / 3_600,
        secs % 3_600 / 60,
        secs % 60,
    );
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m {s}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_timestamps_are_exact() {
        assert_eq!(utc_timestamp(0), "1970-01-01 00:00:00Z");
        assert_eq!(utc_timestamp(951_782_400), "2000-02-29 00:00:00Z");
        assert_eq!(utc_timestamp(1_786_665_600), "2026-08-14 00:00:00Z");
        assert_eq!(utc_timestamp(-5), "-5");
        assert_eq!(utc_timestamp(i64::MAX), i64::MAX.to_string());
    }

    #[test]
    fn sizes_and_durations() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1_536), "1.5 KiB");
        assert_eq!(human_bytes(u64::MAX), "16777215.9 TiB");
        assert_eq!(human_duration(59), "0m 59s");
        assert_eq!(human_duration(3_660), "1h 1m");
        assert_eq!(human_duration(90_000), "1d 1h");
    }

    #[test]
    fn custody_prompt_never_offers_chmod_for_unowned_paths() {
        let finding = |owned| CustodyFinding {
            layout: SafeText::new("state"),
            path: SafeText::new("/x"),
            mode: 0o775,
            uid: 1,
            owned_replaceable: owned,
            remediation: SafeText::new("fix"),
        };
        assert_eq!(CustodyPrompt::for_findings(&[]), CustodyPrompt::Unknown);
        assert_eq!(
            CustodyPrompt::for_findings(&[finding(false)]),
            CustodyPrompt::OthersOnly
        );
        assert!(!CustodyPrompt::OthersOnly.can_repair());
        assert_eq!(
            CustodyPrompt::for_findings(&[finding(true), finding(false)]),
            CustodyPrompt::OwnedAndOther
        );
        assert!(CustodyPrompt::OwnedOnly.can_repair());
    }
}
