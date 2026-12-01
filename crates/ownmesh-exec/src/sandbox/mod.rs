//! Per-command OS sandbox profiles, host capability probing, and receipts.
//!
//! A [`SandboxProfile`] on a [`crate::RunRequest`] is a hard requirement: when
//! the host cannot enforce it the launch fails before spawn instead of running
//! the command unconfined. [`probe_host_sandbox`] reports what this host can
//! enforce so policy can fail closed to `Ask` when confinement is missing.
//!
//! Platform mechanisms:
//! - Linux: Landlock (filesystem, TCP, scopes) plus a seccomp-BPF filter.
//! - macOS: Seatbelt SBPL generation ([`macos_seatbelt`]); per-command launch
//!   wiring is not enabled in this build, so the host reports `Unavailable`.
//! - Windows: honest tier descriptor ([`windows_tier`]); no per-command
//!   confinement tier is active in this build.

#[cfg(target_os = "linux")]
pub(crate) mod linux_landlock;
#[cfg(target_os = "linux")]
pub(crate) mod linux_seccomp;
pub mod macos_seatbelt;
pub mod windows_tier;

use crate::{ExecError, ExecResult};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Network reachability granted to a sandboxed command.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum NetworkPolicy {
    /// No socket creation at all (`socketpair` remains available).
    #[default]
    None,
    /// Outbound TCP only to one local proxy port. Landlock port rules are not
    /// address-bound, so this is reported as a partial network boundary.
    LoopbackProxy { port: u16 },
    /// No network confinement.
    Unrestricted,
}

/// How strongly the host confines a sandboxed command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementTier {
    /// Kernel filesystem and network confinement are both active.
    Full,
    /// Kernel filesystem confinement is active with documented gaps.
    Partial,
    /// Only baseline process hardening; no kernel FS/network confinement.
    BaselineOnly,
    /// No sandbox mechanism is available.
    Unavailable,
}

impl EnforcementTier {
    /// True when a [`SandboxProfile`] can be enforced at launch.
    #[must_use]
    pub const fn confines_filesystem(self) -> bool {
        matches!(self, Self::Full | Self::Partial)
    }
}

/// Coarse network boundary available on the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkConfinement {
    /// No network boundary.
    None,
    /// Socket creation filtered by address family (seccomp).
    SocketFamily,
    /// Socket-family filter plus kernel TCP bind/connect port rules.
    SocketFamilyAndTcpPorts,
}

/// Exact confinement requested for one command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxProfile {
    /// The only persistent tree the command may read (absolute); also
    /// writable when [`Self::workspace_writable`] is set.
    pub workspace_root: PathBuf,
    /// Grant write/create/execute on `workspace_root`. When `false` (default)
    /// the workspace is read-only and writes land only in the private `TMPDIR`.
    #[serde(default)]
    pub workspace_writable: bool,
    /// Extra absolute paths granted read + execute (toolchains, helpers).
    #[serde(default)]
    pub read_exec_paths: Vec<PathBuf>,
    #[serde(default)]
    pub network: NetworkPolicy,
    /// Grant `/dev/tty` and `/dev/pts` read/write.
    #[serde(default)]
    pub allow_tty: bool,
}

impl SandboxProfile {
    /// Offline, read-only workspace profile with no extra paths.
    #[must_use]
    pub fn workspace(root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: root.into(),
            workspace_writable: false,
            read_exec_paths: Vec::new(),
            network: NetworkPolicy::None,
            allow_tty: false,
        }
    }

    /// Reject relative or filesystem-root grants before any resource is built.
    pub fn validate(&self) -> ExecResult<()> {
        let root = &self.workspace_root;
        if !root.is_absolute() || root.parent().is_none() {
            return Err(ExecError::Spawn(
                "sandbox workspace root must be an absolute, non-root path".into(),
            ));
        }
        if self.read_exec_paths.iter().any(|path| !path.is_absolute()) {
            return Err(ExecError::Spawn(
                "sandbox read/exec paths must be absolute".into(),
            ));
        }
        Ok(())
    }
}

/// What this host can enforce (for `system.diagnose` and `sandbox doctor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    pub platform: String,
    pub mechanism: String,
    pub tier: EnforcementTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<u32>,
    pub seccomp_filter: bool,
    pub network: NetworkConfinement,
    /// Known, honest limitations of the active mechanism.
    pub gaps: Vec<String>,
}

impl SandboxCapabilities {
    /// True when a [`SandboxProfile`] would be enforced rather than refused.
    #[must_use]
    pub const fn can_enforce(&self) -> bool {
        self.tier.confines_filesystem()
    }
}

/// Per-execution receipt describing the confinement that was applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxReport {
    pub tier: EnforcementTier,
    pub mechanism: String,
    pub workspace_root: PathBuf,
    pub workspace_writable: bool,
    pub network: NetworkPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landlock_abi: Option<u32>,
    pub seccomp_filter: bool,
    pub gaps: Vec<String>,
}

impl SandboxReport {
    /// Describe `profile` as enforced under `capabilities`.
    #[must_use]
    pub fn describe(profile: &SandboxProfile, capabilities: &SandboxCapabilities) -> Self {
        let mut gaps = capabilities.gaps.clone();
        if matches!(profile.network, NetworkPolicy::LoopbackProxy { .. }) {
            gaps.push(
                "loopback proxy mode is TCP-port (not address) bound: any host on the proxy \
port is reachable"
                    .into(),
            );
        }
        Self {
            tier: capabilities.tier,
            mechanism: capabilities.mechanism.clone(),
            workspace_root: profile.workspace_root.clone(),
            workspace_writable: profile.workspace_writable,
            network: profile.network,
            landlock_abi: capabilities.landlock_abi,
            seccomp_filter: capabilities.seccomp_filter,
            gaps,
        }
    }
}

/// Probe the host sandbox mechanism without changing process state.
#[must_use]
pub fn probe_host_sandbox() -> SandboxCapabilities {
    #[cfg(target_os = "linux")]
    {
        linux_capabilities(
            linux_landlock::abi_version(),
            linux_seccomp::host_seccomp_available(),
        )
    }
    #[cfg(target_os = "macos")]
    {
        macos_seatbelt::host_capabilities()
    }
    #[cfg(windows)]
    {
        windows_tier::windows_capabilities(windows_tier::host_active_tier())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS.into(),
            mechanism: "none".into(),
            tier: EnforcementTier::Unavailable,
            landlock_abi: None,
            seccomp_filter: false,
            network: NetworkConfinement::None,
            gaps: vec!["no sandbox mechanism is implemented for this platform".into()],
        }
    }
}

/// Classify Linux capabilities from a Landlock ABI and seccomp availability.
#[cfg(target_os = "linux")]
pub(crate) fn linux_capabilities(abi: Option<u32>, seccomp: bool) -> SandboxCapabilities {
    let mut gaps = Vec::new();
    let tier = match (abi, seccomp) {
        (Some(abi), true) if abi >= 4 => EnforcementTier::Full,
        (Some(_), true) => {
            gaps.push("landlock ABI < 4: TCP is confined only by socket-family filtering".into());
            EnforcementTier::Partial
        }
        (Some(_), false) => {
            gaps.push("seccomp filtering unavailable: sandbox launches are refused".into());
            EnforcementTier::BaselineOnly
        }
        (None, true) => {
            gaps.push("landlock unavailable: no kernel filesystem confinement".into());
            EnforcementTier::BaselineOnly
        }
        (None, false) => {
            gaps.push("neither landlock nor seccomp filtering is available".into());
            EnforcementTier::Unavailable
        }
    };
    if abi.is_some() {
        gaps.push(
            "landlock does not mediate chmod/chown/utimes/xattr/stat outside the grant \
(DAC still applies)"
                .into(),
        );
    }
    if abi.is_some_and(|abi| abi < 6) {
        gaps.push("landlock ABI < 6: signals to same-user processes are not scoped".into());
    }
    if abi.is_some_and(|abi| abi < 3) {
        gaps.push("landlock ABI < 3: truncate(2) is not restricted".into());
    }
    let network = match (abi, seccomp) {
        (Some(abi), true) if abi >= 4 => NetworkConfinement::SocketFamilyAndTcpPorts,
        (_, true) => NetworkConfinement::SocketFamily,
        _ => NetworkConfinement::None,
    };
    SandboxCapabilities {
        platform: "linux".into(),
        mechanism: "landlock+seccomp".into(),
        tier,
        landlock_abi: abi,
        seccomp_filter: seccomp,
        network,
        gaps,
    }
}

/// Private per-command `TMPDIR` (`0700`), removed when the command finishes.
#[cfg(target_os = "linux")]
pub(crate) struct PrivateTmp {
    path: PathBuf,
}

#[cfg(target_os = "linux")]
impl PrivateTmp {
    fn create() -> ExecResult<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let path = std::env::temp_dir().join(format!("ownmesh-sbx-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(target_os = "linux")]
impl Drop for PrivateTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Git environment forced on every sandboxed launch. The `GIT_CONFIG_*`
/// entries have the precedence of `git -c` (above repository config). Vetted
/// auto-run `git` must not execute a workspace-planted fsmonitor, hook, pager,
/// external diff, SSH command, or signature program, load global or system
/// config, enter submodules, prompt, or reach any transport. Arbitrarily named
/// filter and diff drivers cannot be neutralized here; the daemon refuses the
/// lift for repositories that define them. The caller overlay can never set
/// `GIT_CONFIG_*`.
#[cfg(target_os = "linux")]
pub(crate) const SANDBOX_GIT_ENV: &[(&str, &str)] = &[
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_CONFIG_SYSTEM", "/dev/null"),
    ("GIT_NO_LAZY_FETCH", "1"),
    ("GIT_ALLOW_PROTOCOL", ""),
    ("GIT_TERMINAL_PROMPT", "0"),
    ("GIT_CONFIG_COUNT", "11"),
    ("GIT_CONFIG_KEY_0", "core.fsmonitor"),
    ("GIT_CONFIG_VALUE_0", "false"),
    ("GIT_CONFIG_KEY_1", "core.hooksPath"),
    ("GIT_CONFIG_VALUE_1", "/dev/null"),
    ("GIT_CONFIG_KEY_2", "core.pager"),
    ("GIT_CONFIG_VALUE_2", "cat"),
    ("GIT_CONFIG_KEY_3", "diff.external"),
    ("GIT_CONFIG_VALUE_3", ""),
    ("GIT_CONFIG_KEY_4", "protocol.ext.allow"),
    ("GIT_CONFIG_VALUE_4", "never"),
    ("GIT_CONFIG_KEY_5", "core.attributesFile"),
    ("GIT_CONFIG_VALUE_5", "/dev/null"),
    ("GIT_CONFIG_KEY_6", "core.sshCommand"),
    ("GIT_CONFIG_VALUE_6", "/bin/false"),
    ("GIT_CONFIG_KEY_7", "log.showSignature"),
    ("GIT_CONFIG_VALUE_7", "false"),
    ("GIT_CONFIG_KEY_8", "gpg.program"),
    ("GIT_CONFIG_VALUE_8", "/bin/false"),
    ("GIT_CONFIG_KEY_9", "status.submoduleSummary"),
    ("GIT_CONFIG_VALUE_9", "false"),
    ("GIT_CONFIG_KEY_10", "diff.ignoreSubmodules"),
    ("GIT_CONFIG_VALUE_10", "all"),
];

/// Build the parent-side sandbox state (ruleset fd, BPF program, `TMPDIR`)
/// before `fork()`. Fails closed when the host cannot enforce `profile`.
#[cfg(target_os = "linux")]
pub(crate) fn prepare_linux(
    profile: &SandboxProfile,
) -> ExecResult<(linux_landlock::ChildSandbox, PrivateTmp)> {
    profile.validate()?;
    let capabilities = probe_host_sandbox();
    let abi = capabilities
        .landlock_abi
        .filter(|_| capabilities.can_enforce())
        .ok_or_else(|| {
            ExecError::Spawn(format!(
                "sandbox required but host tier is {:?}: {}",
                capabilities.tier,
                capabilities.gaps.join("; ")
            ))
        })?;
    let tmp = PrivateTmp::create()?;
    let child = linux_landlock::ChildSandbox::build(profile, abi, tmp.path())?;
    Ok((child, tmp))
}

/// Attach `profile` to an ordinary (path-resolved) command. The returned guard
/// owns the private `TMPDIR` and must outlive the child.
#[cfg(target_os = "linux")]
pub(crate) fn attach_ordinary(
    command: &mut tokio::process::Command,
    profile: Option<&SandboxProfile>,
) -> ExecResult<Option<PrivateTmp>> {
    let Some(profile) = profile else {
        return Ok(None);
    };
    let (child, tmp) = prepare_linux(profile)?;
    command.env("TMPDIR", tmp.path());
    command.envs(SANDBOX_GIT_ENV.iter().copied());
    // SAFETY: `apply_in_child` performs only raw syscalls on data preallocated
    // in the parent (no allocation, locking, or unwinding after fork).
    unsafe {
        command.pre_exec(move || child.apply_in_child());
    }
    Ok(Some(tmp))
}

/// Non-Linux launches cannot enforce a profile yet: refuse instead of running
/// the command unconfined.
#[cfg(not(target_os = "linux"))]
pub(crate) fn attach_ordinary(
    _command: &mut tokio::process::Command,
    profile: Option<&SandboxProfile>,
) -> ExecResult<Option<()>> {
    reject_unenforceable(profile).map(|()| None)
}

/// Fail closed when a profile is requested on a host without launch wiring.
#[cfg(not(target_os = "linux"))]
pub(crate) fn reject_unenforceable(profile: Option<&SandboxProfile>) -> ExecResult<()> {
    if profile.is_some() {
        return Err(ExecError::Spawn(format!(
            "per-command sandbox enforcement is unavailable on {}; refusing to run unconfined",
            std::env::consts::OS
        )));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn linux_tiers_are_honest_about_missing_mechanisms() {
        assert_eq!(
            linux_capabilities(Some(6), true).tier,
            EnforcementTier::Full
        );
        let v4 = linux_capabilities(Some(4), true);
        assert_eq!(v4.tier, EnforcementTier::Full);
        assert!(v4.gaps.iter().any(|gap| gap.contains("signals")));
        assert_eq!(v4.network, NetworkConfinement::SocketFamilyAndTcpPorts);
        let v1 = linux_capabilities(Some(1), true);
        assert_eq!(v1.tier, EnforcementTier::Partial);
        assert_eq!(v1.network, NetworkConfinement::SocketFamily);
        assert_eq!(
            linux_capabilities(Some(5), false).tier,
            EnforcementTier::BaselineOnly
        );
        assert_eq!(
            linux_capabilities(None, true).tier,
            EnforcementTier::BaselineOnly
        );
        assert_eq!(
            linux_capabilities(None, false).tier,
            EnforcementTier::Unavailable
        );
        assert!(!linux_capabilities(None, true).can_enforce());
    }

    #[test]
    fn profile_validation_rejects_relative_and_root_grants() {
        assert!(SandboxProfile::workspace("rel").validate().is_err());
        assert!(SandboxProfile::workspace("/").validate().is_err());
        let mut profile = SandboxProfile::workspace("/srv/ws");
        assert!(profile.validate().is_ok());
        profile.read_exec_paths.push(PathBuf::from("tools"));
        assert!(profile.validate().is_err());
    }

    #[test]
    fn network_policy_wire_shape_is_tagged() {
        let value = serde_json::to_value(NetworkPolicy::LoopbackProxy { port: 8080 }).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"mode": "loopback_proxy", "port": 8080})
        );
        let parsed: SandboxProfile =
            serde_json::from_value(serde_json::json!({"workspace_root": "/w"})).unwrap();
        assert_eq!(parsed.network, NetworkPolicy::None);
        assert!(
            !parsed.workspace_writable,
            "workspace must default read-only"
        );
        assert!(serde_json::from_value::<SandboxProfile>(
            serde_json::json!({"workspace_root": "/w", "extra": 1})
        )
        .is_err());
    }

    #[test]
    fn private_tmp_is_owner_only_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = PrivateTmp::create().unwrap();
        let path = tmp.path().to_path_buf();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::write(path.join("f"), b"x").unwrap();
        drop(tmp);
        assert!(!path.exists());
    }

    #[test]
    fn sandbox_git_config_count_matches_its_entries() {
        let value = |name: &str| {
            SANDBOX_GIT_ENV
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| *value)
        };
        let count: usize = value("GIT_CONFIG_COUNT").unwrap().parse().unwrap();
        let keys = SANDBOX_GIT_ENV
            .iter()
            .filter(|(key, _)| key.starts_with("GIT_CONFIG_KEY_"))
            .count();
        assert_eq!(count, keys);
        for index in 0..count {
            assert!(value(&format!("GIT_CONFIG_KEY_{index}")).is_some());
            assert!(value(&format!("GIT_CONFIG_VALUE_{index}")).is_some());
        }
        for (key, expected) in [
            ("log.showSignature", "false"),
            ("gpg.program", "/bin/false"),
            ("diff.ignoreSubmodules", "all"),
        ] {
            let index = (0..count)
                .find(|index| value(&format!("GIT_CONFIG_KEY_{index}")) == Some(key))
                .unwrap();
            assert_eq!(value(&format!("GIT_CONFIG_VALUE_{index}")), Some(expected));
        }
    }

    #[test]
    fn report_records_proxy_gap() {
        let caps = linux_capabilities(Some(4), true);
        let mut profile = SandboxProfile::workspace("/srv/ws");
        profile.network = NetworkPolicy::LoopbackProxy { port: 3128 };
        let report = SandboxReport::describe(&profile, &caps);
        assert!(report
            .gaps
            .iter()
            .any(|gap| gap.contains("TCP-port (not address) bound")));
        assert!(!report.gaps.iter().any(|gap| gap.contains("UDP")));
        assert_eq!(report.workspace_root, Path::new("/srv/ws"));
    }
}
