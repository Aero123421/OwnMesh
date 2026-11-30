//! Per-command OS sandbox admission and reporting for `command.run`.
//!
//! The daemon tags vetted developer argv `safe_dev_command`. Under the
//! Developer preset it additionally binds the command to its registered
//! workspace root and tags `sandbox_enforced`, but only when this host can
//! enforce the profile. The persisted `ExecParams::sandbox_root` makes the
//! launch carry that profile, and the exec layer refuses to spawn if it cannot
//! be enforced, so the policy lift can never run a command unconfined.

use ownmesh_exec::sandbox::{
    probe_host_sandbox, SandboxCapabilities, SandboxProfile, SandboxReport,
};
use ownmesh_exec::CommandKind;
use ownmesh_policy::{
    is_safe_dev_command, AccessPreset, TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED,
};
use serde_json::Value;
use std::path::Path;

/// Presets whose filesystem tools are bound to registered workspace roots.
pub(super) fn preset_enforces_workspace(preset: AccessPreset) -> bool {
    matches!(
        preset,
        AccessPreset::WorkspaceOnly | AccessPreset::Recommended | AccessPreset::Developer
    )
}

/// Presets that refuse every `command.run` at admission (no OS confinement
/// path). Developer instead routes commands through policy.
pub(super) fn preset_denies_commands(preset: AccessPreset) -> bool {
    preset_enforces_workspace(preset) && preset != AccessPreset::Developer
}

/// Server-computed exec admission facts.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ExecSandboxAdmission {
    pub tags: Vec<String>,
    /// Registered workspace root the launch must be confined to.
    pub sandbox_root: Option<String>,
}

/// Inputs describing one admitted command, all computed by the daemon.
pub(super) struct ExecCandidate<'a> {
    pub kind: CommandKind,
    /// Program exactly as requested (before PATH resolution).
    pub requested_program: &'a str,
    pub args: &'a [String],
    pub elevated: bool,
    /// Resolved invocation and backing paths of the program.
    pub executables: &'a [&'a Path],
    pub workspace_root: Option<&'a Path>,
    /// Trees a sandbox grant must never contain (`$HOME`, daemon state).
    pub protected: &'a [&'a Path],
}

/// Classify `candidate` under `preset` on a host with `capabilities`.
pub(super) fn exec_admission(
    preset: AccessPreset,
    candidate: &ExecCandidate<'_>,
    capabilities: &SandboxCapabilities,
) -> ExecSandboxAdmission {
    if !matches!(candidate.kind, CommandKind::Structured)
        || candidate.elevated
        || !is_safe_dev_command(candidate.requested_program, candidate.args)
    {
        return ExecSandboxAdmission::default();
    }
    let mut admission = ExecSandboxAdmission {
        tags: vec![TAG_SAFE_DEV_COMMAND.to_owned()],
        sandbox_root: None,
    };
    let Some(root) = candidate.workspace_root else {
        return admission;
    };
    // A workspace-resident binary that shadows a vetted tool name is payload,
    // not the vetted tool: never auto-run it.
    let workspace_resident = candidate
        .executables
        .iter()
        .any(|path| path.starts_with(root));
    // Linux grants the whole root read-write with no trailing denylist, so a
    // root containing `$HOME` or OwnMesh state would expose credentials.
    let root_too_broad = candidate
        .protected
        .iter()
        .any(|protected| protected.starts_with(root));
    // Auto-run must not bypass the Ask that `filesystem.read` gets for
    // credential-like paths (`cat .env`).
    let names_sensitive_path = candidate.args.iter().any(|arg| {
        let value = arg.split_once('=').map_or(arg.as_str(), |(_, value)| value);
        !super::sensitive_path_tags(value, false).is_empty()
    });
    if preset == AccessPreset::Developer
        && capabilities.can_enforce()
        && !workspace_resident
        && !root_too_broad
        && !names_sensitive_path
    {
        admission.tags.push(TAG_SANDBOX_ENFORCED.to_owned());
        admission.sandbox_root = Some(root.to_string_lossy().into_owned());
    }
    admission
}

/// Launch profile for a persisted `sandbox_root`: workspace RW, offline.
pub(super) fn sandbox_profile(root: &str) -> SandboxProfile {
    SandboxProfile::workspace(root)
}

/// Execution receipt for a sandboxed launch.
pub(super) fn sandbox_report(profile: &SandboxProfile) -> Value {
    serde_json::to_value(SandboxReport::describe(profile, &probe_host_sandbox()))
        .unwrap_or(Value::Null)
}

/// `system.diagnose` section describing host sandbox enforcement.
pub(super) fn sandbox_capabilities_json() -> Value {
    serde_json::to_value(probe_host_sandbox()).unwrap_or(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_exec::sandbox::{EnforcementTier, NetworkConfinement};

    fn capabilities(tier: EnforcementTier) -> SandboxCapabilities {
        SandboxCapabilities {
            platform: "test".into(),
            mechanism: "test".into(),
            tier,
            landlock_abi: None,
            seccomp_filter: true,
            network: NetworkConfinement::SocketFamily,
            gaps: Vec::new(),
        }
    }

    fn admit(
        preset: AccessPreset,
        program: &str,
        args: &[&str],
        executable: &str,
        tier: EnforcementTier,
    ) -> ExecSandboxAdmission {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        let executable = Path::new(executable);
        exec_admission(
            preset,
            &ExecCandidate {
                kind: CommandKind::Structured,
                requested_program: program,
                args: &args,
                elevated: false,
                executables: &[executable],
                workspace_root: Some(Path::new("/srv/ws")),
                protected: &[Path::new("/home/dev"), Path::new("/srv/state")],
            },
            &capabilities(tier),
        )
    }

    #[test]
    fn developer_binds_vetted_commands_to_the_workspace_sandbox() {
        let admission = admit(
            AccessPreset::Developer,
            "git",
            &["status"],
            "/usr/bin/git",
            EnforcementTier::Full,
        );
        assert_eq!(admission.tags, [TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED]);
        assert_eq!(admission.sandbox_root.as_deref(), Some("/srv/ws"));
    }

    #[test]
    fn unenforceable_hosts_and_other_presets_only_tag_the_argv() {
        for (preset, tier) in [
            (AccessPreset::Developer, EnforcementTier::BaselineOnly),
            (AccessPreset::Developer, EnforcementTier::Unavailable),
            (AccessPreset::FullAccess, EnforcementTier::Full),
            (AccessPreset::Recommended, EnforcementTier::Full),
        ] {
            let admission = admit(preset, "git", &["status"], "/usr/bin/git", tier);
            assert_eq!(
                admission.tags,
                [TAG_SAFE_DEV_COMMAND],
                "{preset:?} {tier:?}"
            );
            assert_eq!(admission.sandbox_root, None);
        }
    }

    #[test]
    fn unvetted_elevated_raw_and_workspace_resident_commands_get_nothing() {
        let tier = EnforcementTier::Full;
        let dev = AccessPreset::Developer;
        assert_eq!(
            admit(dev, "python3", &["-c", "1"], "/usr/bin/python3", tier),
            ExecSandboxAdmission::default()
        );
        let shadow = admit(dev, "git", &["status"], "/srv/ws/bin/git", tier);
        assert_eq!(shadow.tags, [TAG_SAFE_DEV_COMMAND]);
        assert_eq!(shadow.sandbox_root, None);
        let args = vec!["status".to_owned()];
        let mut candidate = ExecCandidate {
            kind: CommandKind::RawShell,
            requested_program: "git",
            args: &args,
            elevated: false,
            executables: &[],
            workspace_root: Some(Path::new("/srv/ws")),
            protected: &[],
        };
        assert_eq!(
            exec_admission(dev, &candidate, &capabilities(tier)),
            ExecSandboxAdmission::default()
        );
        candidate.kind = CommandKind::Structured;
        candidate.elevated = true;
        assert_eq!(
            exec_admission(dev, &candidate, &capabilities(tier)),
            ExecSandboxAdmission::default()
        );
    }

    #[test]
    fn sensitive_arguments_and_overbroad_roots_fall_back_to_ask() {
        let dev = AccessPreset::Developer;
        let tier = EnforcementTier::Full;
        for args in [&[".env"][..], &["--", "id_rsa"], &["--file=.env"]] {
            let admission = admit(dev, "cat", args, "/usr/bin/cat", tier);
            assert_eq!(admission.sandbox_root, None, "{args:?}");
        }
        let args = vec!["status".to_owned()];
        for root in ["/home", "/home/dev", "/srv", "/"] {
            let candidate = ExecCandidate {
                kind: CommandKind::Structured,
                requested_program: "git",
                args: &args,
                elevated: false,
                executables: &[Path::new("/usr/bin/git")],
                workspace_root: Some(Path::new(root)),
                protected: &[Path::new("/home/dev"), Path::new("/srv/state")],
            };
            let admission = exec_admission(dev, &candidate, &capabilities(tier));
            assert_eq!(admission.sandbox_root, None, "root {root}");
        }
    }

    #[test]
    fn developer_enforces_workspace_but_routes_commands_to_policy() {
        assert!(preset_enforces_workspace(AccessPreset::Developer));
        assert!(!preset_denies_commands(AccessPreset::Developer));
        assert!(preset_denies_commands(AccessPreset::Recommended));
        assert!(!preset_enforces_workspace(AccessPreset::FullAccess));
    }

    #[test]
    fn diagnose_section_reports_the_host_tier() {
        let section = sandbox_capabilities_json();
        assert!(section["tier"].is_string());
        assert!(section["gaps"].is_array());
    }
}
