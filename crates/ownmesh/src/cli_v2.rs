//! v2 command tree: `sandbox`, `notify`, `passkey`, `cp`, `transfers`, `up`,
//! `audit`, plus shared strict value types and human-duration parsers.

use crate::cli_policy::PolicyPresetArg;
use clap::{Args, Subcommand, ValueEnum};
use std::time::Duration;

fn duration_secs(raw: &str, min: u64, max: u64) -> Result<u64, String> {
    ownmesh_client::parse_bounded_duration(raw, Duration::from_secs(min), Duration::from_secs(max))
        .map(|value| value.as_secs())
        .map_err(|err| err.to_string())
}

/// `grants mint --ttl`: 1s..=4h.
pub fn grant_mint_ttl(raw: &str) -> Result<i64, String> {
    duration_secs(raw, 1, 14_400).and_then(|secs| i64::try_from(secs).map_err(|e| e.to_string()))
}

/// `approval approve --grant-ttl`: 1s..=24h.
pub fn approval_grant_ttl(raw: &str) -> Result<i64, String> {
    duration_secs(raw, 1, 86_400).and_then(|secs| i64::try_from(secs).map_err(|e| e.to_string()))
}

/// `transfer plan --ttl`: 1m..=24h.
pub fn transfer_plan_ttl(raw: &str) -> Result<u32, String> {
    duration_secs(raw, 60, 86_400).and_then(|secs| u32::try_from(secs).map_err(|e| e.to_string()))
}

/// `exec --timeout`: 1s..=1h, returned in milliseconds.
pub fn exec_timeout_ms(raw: &str) -> Result<u64, String> {
    duration_secs(raw, 1, 3_600).map(|secs| secs * 1_000)
}

/// `cp --wait --timeout`: 1s..=24h.
pub fn wait_timeout(raw: &str) -> Result<Duration, String> {
    duration_secs(raw, 1, 86_400).map(Duration::from_secs)
}

/// Update channels the signed self-updater accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdateChannelArg {
    /// Latest non-prerelease release.
    Stable,
    /// Latest release including prereleases.
    Beta,
}

impl UpdateChannelArg {
    /// Config wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
        }
    }
}

/// `ownmesh sandbox` subcommands.
#[derive(Debug, Subcommand)]
pub enum SandboxCmd {
    /// Probe this host's OS sandbox and report what it can enforce.
    Doctor(SandboxDoctorArgs),
}

/// `ownmesh sandbox doctor` arguments.
#[derive(Debug, Clone, Args)]
pub struct SandboxDoctorArgs {
    /// Also check one registered workspace root (asks the local daemon).
    #[arg(long, value_name = "ID")]
    pub test_workspace: Option<String>,
    /// Exit non-zero unless the host enforces filesystem confinement (and the
    /// tested workspace, if any, is eligible).
    #[arg(long)]
    pub strict: bool,
}

/// Notification target kinds accepted by `notify add`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NotifyKindArg {
    /// Browser Web Push via the control plane.
    Webpush,
    /// HTTPS webhook (URL stored in the OS keychain).
    Webhook,
    /// OS desktop notifications on this device.
    Desktop,
}

/// `ownmesh notify` subcommands.
#[derive(Debug, Subcommand)]
pub enum NotifyCmd {
    /// Enable a notification channel (all channels are off by default).
    Add {
        /// Channel kind.
        kind: NotifyKindArg,
        /// Target id for webpush/webhook (`[a-z0-9_-]`, not `desktop`; default: the kind).
        #[arg(long)]
        id: Option<String>,
        /// Deprecated: a URL argument lands in shell history and process
        /// listings. Prefer `--url-stdin`, `--url-file`, or the hidden prompt.
        #[arg(long, value_name = "URL", conflicts_with_all = ["url_stdin", "url_file"])]
        url: Option<String>,
        /// Read the webhook endpoint (`https://` to a public host) from stdin.
        /// It is stored in the keychain, never in config.
        #[arg(long, conflicts_with = "url_file")]
        url_stdin: bool,
        /// Read the webhook endpoint from a file.
        #[arg(long, value_name = "PATH")]
        url_file: Option<std::path::PathBuf>,
    },
    /// Show notification settings and targets.
    List,
    /// Send a test notification through every enabled channel.
    Test,
    /// Silence all notifications without removing them.
    Pause,
    /// Resume paused notifications.
    Resume,
    /// Remove a target (or `desktop` to turn desktop notifications off).
    Remove {
        /// Target id, or `desktop`.
        id: String,
    },
}

/// `ownmesh passkey` subcommands. Owner passkeys are managed only in the
/// browser at `<issuer>/settings/passkeys`; both subcommands open that page.
#[derive(Debug, Subcommand)]
pub enum PasskeyCmd {
    /// Register a new passkey (opens the browser; WebAuthn needs one).
    Add,
    /// List, rename, or remove passkeys (opens the browser settings page).
    Manage,
}

/// What `cp` does when the destination already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnConflict {
    /// Fail closed (default).
    Fail,
    /// Copy to `<name> (copy N).<ext>` instead.
    Rename,
    /// Replace only if the destination matches `--expected-sha256`.
    Overwrite,
}

/// `ownmesh cp` arguments.
#[derive(Debug, Clone, Args)]
pub struct CpArgs {
    /// Source: `device:path` (default workspace) or `device:ws_id/path`.
    pub src: String,
    /// Destination: `device:path` or `device:ws_id/path`.
    pub dst: String,
    /// Destination conflict handling.
    #[arg(long, value_enum, default_value_t = OnConflict::Fail)]
    pub on_conflict: OnConflict,
    /// SHA-256 the existing destination must have (required with `--on-conflict overwrite`).
    #[arg(long, value_name = "HEX")]
    pub expected_sha256: Option<String>,
    /// Wait until the transfer reaches a terminal state.
    #[arg(long)]
    pub wait: bool,
    /// How long `--wait` polls (e.g. `10m`).
    #[arg(long, value_name = "DUR", default_value = "10m", value_parser = wait_timeout)]
    pub timeout: Duration,
}

/// `ownmesh transfers` arguments.
#[derive(Debug, Args)]
pub struct TransfersArgs {
    /// Operation (default: `ls`).
    #[command(subcommand)]
    pub command: Option<TransfersCmd>,
}

/// `ownmesh transfers` subcommands.
#[derive(Debug, Subcommand)]
pub enum TransfersCmd {
    /// List recent transfers.
    Ls,
    /// Cancel a transfer.
    Cancel {
        /// Transfer id.
        id: String,
    },
}

/// `ownmesh up` arguments.
#[derive(Debug, Clone, Args)]
pub struct UpArgs {
    /// Control-plane host or URL (custom domains welcome; `https://` implied).
    #[arg(long, value_name = "HOST")]
    pub domain: Option<String>,
    /// Device display name used at enrollment.
    #[arg(long)]
    pub name: Option<String>,
    /// Policy preset (default: recommended).
    #[arg(long, value_enum)]
    pub preset: Option<PolicyPresetArg>,
    /// Never prompt; fail closed when a required value is missing.
    #[arg(long)]
    pub non_interactive: bool,
    /// Opt in to desktop approval notifications (off unless given).
    #[arg(long)]
    pub notify_desktop: bool,
    /// Overwrite an existing configuration.
    #[arg(long)]
    pub force: bool,
}

/// `ownmesh audit` subcommands.
#[derive(Debug, Subcommand)]
pub enum AuditCmd {
    /// Verify the hash-chained audit log offline; non-zero exit on tampering.
    Verify {
        /// Audit log directory (default: the daemon's `logs` directory).
        #[arg(long, value_name = "DIR")]
        path: Option<std::path::PathBuf>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_parsers_accept_human_and_bare_seconds() {
        assert_eq!(grant_mint_ttl("30m"), Ok(1_800));
        assert_eq!(grant_mint_ttl("1800"), Ok(1_800));
        assert!(grant_mint_ttl("5h").is_err());
        assert_eq!(transfer_plan_ttl("1h"), Ok(3_600));
        assert!(transfer_plan_ttl("30s").is_err());
        assert_eq!(exec_timeout_ms("30s"), Ok(30_000));
        assert_eq!(approval_grant_ttl("1d"), Ok(86_400));
        assert_eq!(wait_timeout("15m"), Ok(Duration::from_secs(900)));
    }
}
