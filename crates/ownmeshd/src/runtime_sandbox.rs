//! Per-command OS sandbox admission and reporting for `command.run`.
//!
//! The daemon tags vetted developer argv `safe_dev_command`. Under the
//! Developer preset it additionally binds the command to its registered
//! workspace root and tags `sandbox_enforced`, but only when this host can
//! enforce the profile, the caller supplied no environment overlay, the root
//! exposes no credentials or daemon state, and (for `git`) the repository's own
//! config runs no program and it has no submodules. The persisted
//! `ExecParams::sandbox_root` makes the launch carry a read-only workspace
//! profile, and the exec layer refuses to spawn if it cannot be enforced, so
//! the policy lift can never run a command unconfined.

use ownmesh_config::OwnMeshPaths;
use ownmesh_exec::sandbox::{
    probe_host_sandbox, SandboxCapabilities, SandboxProfile, SandboxReport,
};
use ownmesh_exec::CommandKind;
use ownmesh_policy::{
    is_safe_dev_command, AccessPreset, TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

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
    /// Resolved working directory (the workspace root when absent).
    pub cwd: Option<&'a Path>,
    /// Caller supplied an environment overlay (`GIT_*`, `CARGO_*`, ... can
    /// redirect a vetted tool to workspace-controlled programs or config).
    pub has_caller_env: bool,
    /// Host trees the sandbox root is checked against.
    pub protected: &'a ProtectedTrees,
}

/// Credential stores a sandbox root may never be (or live inside).
const CREDENTIAL_DIR_NAMES: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".cargo"];

/// `path` as given plus its canonical form (raw only when it cannot be
/// resolved), so a symlinked `$HOME` or daemon dir cannot hide containment.
fn path_forms(path: &Path) -> Vec<PathBuf> {
    let raw = path.to_path_buf();
    match std::fs::canonicalize(path) {
        Ok(canonical) if canonical != raw => vec![raw, canonical],
        _ => vec![raw],
    }
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Host trees an auto-run sandbox root is checked against.
pub(super) struct ProtectedTrees {
    /// `$HOME`, every daemon dir, and credential homes (which may be symlinks
    /// to trees outside `$HOME`): a root may never contain one.
    contained: Vec<PathBuf>,
    /// Daemon dirs (and `~/.config/ownmesh`): a root may not live inside one
    /// unless it is inside the default workspace.
    daemon_dirs: Vec<PathBuf>,
    /// Credential homes (`~/.ssh`, ...): a root may never live inside one.
    credential_homes: Vec<PathBuf>,
    /// Canonical `state_dir/workspace`, the daemon's default workspace (which
    /// lives inside `state_dir`, and inside `config_dir` on macOS).
    default_workspace: PathBuf,
}

impl ProtectedTrees {
    pub(super) fn new(paths: &OwnMeshPaths, home: Option<&Path>) -> Self {
        let mut daemon_dirs: Vec<PathBuf> = [
            &paths.state_dir,
            &paths.config_dir,
            &paths.runtime_dir,
            &paths.cache_dir,
        ]
        .into_iter()
        .flat_map(|dir| path_forms(dir))
        .collect();
        let mut contained = daemon_dirs.clone();
        let mut credential_homes = Vec::new();
        if let Some(home) = home {
            contained.extend(path_forms(home));
            daemon_dirs.extend(path_forms(&home.join(".config").join("ownmesh")));
            for name in CREDENTIAL_DIR_NAMES {
                credential_homes.extend(path_forms(&home.join(name)));
            }
            contained.extend(credential_homes.iter().cloned());
        }
        Self {
            contained,
            daemon_dirs,
            credential_homes,
            default_workspace: canonical_or_raw(&paths.state_dir.join("workspace")),
        }
    }

    /// True when granting `root` could expose credentials or daemon state.
    pub(super) fn rejects(&self, root: &Path) -> bool {
        let roots = path_forms(root);
        let inside = |trees: &[PathBuf]| {
            roots
                .iter()
                .any(|root| trees.iter().any(|tree| root.starts_with(tree)))
        };
        let contains_protected = self
            .contained
            .iter()
            .any(|tree| roots.iter().any(|root| tree.starts_with(root)));
        let credential_like = roots.iter().any(|root| {
            root.components().any(|part| {
                part.as_os_str()
                    .to_str()
                    .is_some_and(|name| CREDENTIAL_DIR_NAMES.contains(&name))
            }) || !super::sensitive_path_tags(&root.to_string_lossy(), false).is_empty()
        });
        // Only the resolved root may claim the default-workspace exemption: a
        // symlink inside the workspace must not reach `state_dir/keys`.
        let in_default_workspace = canonical_or_raw(root).starts_with(&self.default_workspace);
        contains_protected
            || credential_like
            || inside(&self.credential_homes)
            || (inside(&self.daemon_dirs) && !in_default_workspace)
    }
}

/// True when `root` could be granted as an auto-run sandbox root: it exposes
/// no `$HOME`, credential store, or daemon state. Reported by
/// `workspace.show` so `ownmesh sandbox doctor --test-workspace` uses this
/// exact rule instead of a CLI copy.
pub(super) fn sandbox_root_eligible(paths: &OwnMeshPaths, root: &Path) -> bool {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    root.is_absolute() && !ProtectedTrees::new(paths, home.as_deref()).rejects(root)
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
    // Linux grants the whole root with no trailing denylist, so a root that
    // contains `$HOME` or OwnMesh state, sits inside daemon dirs, or is itself
    // a credential store would expose secrets.
    let root_too_broad = candidate.protected.rejects(root);
    // Auto-run must not bypass the Ask that `filesystem.read` gets for
    // credential-like paths (`cat .env`).
    let names_sensitive_path = candidate.args.iter().any(|arg| {
        let value = arg.split_once('=').map_or(arg.as_str(), |(_, value)| value);
        !super::sensitive_path_tags(value, false).is_empty()
    });
    if preset == AccessPreset::Developer
        && capabilities.can_enforce()
        && !candidate.has_caller_env
        && !workspace_resident
        && !root_too_broad
        && !names_sensitive_path
        && git_repo_preflight_passes(candidate, root)
    {
        admission.tags.push(TAG_SANDBOX_ENFORCED.to_owned());
        admission.sandbox_root = Some(root.to_string_lossy().into_owned());
    }
    admission
}

/// Sandboxed `git` still runs the repository's own filter, diff, and signing
/// programs, and enters submodules with their own config: the forced
/// `SANDBOX_GIT_ENV` cannot neutralize arbitrarily named drivers. Grant the
/// lift only to a repository `ownmesh-fs` resolved inside the workspace and
/// found free of such config; anything unresolvable falls back to Ask. Runs
/// last, so Git is spawned only when the lift would otherwise be granted.
fn git_repo_preflight_passes(candidate: &ExecCandidate<'_>, root: &Path) -> bool {
    let program = candidate.requested_program.to_ascii_lowercase();
    if program.strip_suffix(".exe").unwrap_or(&program) != "git" {
        return true;
    }
    ownmesh_fs::preflight_repo_config(candidate.cwd.unwrap_or(root), root).is_ok()
}

/// Launch profile for a persisted `sandbox_root`: workspace read-only (writes
/// land only in the private `TMPDIR`), offline. Auto-run must not be able to
/// plant execution traps or modify the workspace without an approval.
pub(super) fn sandbox_profile(root: &str) -> SandboxProfile {
    SandboxProfile {
        workspace_writable: false,
        ..SandboxProfile::workspace(root)
    }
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

    fn protected() -> ProtectedTrees {
        ProtectedTrees::new(
            &OwnMeshPaths::for_base("/srv"),
            Some(Path::new("/home/dev")),
        )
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
                cwd: None,
                has_caller_env: false,
                protected: &protected(),
            },
            &capabilities(tier),
        )
    }

    fn root_admitted(root: &Path, protected: &ProtectedTrees) -> bool {
        let args = vec!["-la".to_owned()];
        let candidate = ExecCandidate {
            kind: CommandKind::Structured,
            requested_program: "ls",
            args: &args,
            elevated: false,
            executables: &[Path::new("/usr/bin/ls")],
            workspace_root: Some(root),
            cwd: None,
            has_caller_env: false,
            protected,
        };
        let admission = exec_admission(
            AccessPreset::Developer,
            &candidate,
            &capabilities(EnforcementTier::Full),
        );
        admission.sandbox_root.is_some()
    }

    #[test]
    fn developer_binds_vetted_commands_to_the_workspace_sandbox() {
        let admission = admit(
            AccessPreset::Developer,
            "ls",
            &["-la"],
            "/usr/bin/ls",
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
        let protected = protected();
        let mut candidate = ExecCandidate {
            kind: CommandKind::RawShell,
            requested_program: "git",
            args: &args,
            elevated: false,
            executables: &[],
            workspace_root: Some(Path::new("/srv/ws")),
            cwd: None,
            has_caller_env: false,
            protected: &protected,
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
            let admission = admit(dev, "wc", args, "/usr/bin/wc", tier);
            assert_eq!(admission.sandbox_root, None, "{args:?}");
        }
        let protected = protected();
        for root in [
            "/home",
            "/home/dev",
            "/srv",
            "/",
            // Inside daemon dirs (other than the default workspace).
            "/srv/config",
            "/srv/config/proj",
            "/srv/runtime",
            "/srv/cache/proj",
            "/srv/state",
            "/srv/state/keys",
            "/home/dev/.config/ownmesh/ws",
            // Credential stores, wherever they are.
            "/home/dev/.ssh",
            "/home/dev/.ssh/keys",
            "/home/dev/.aws",
            "/home/dev/.gnupg",
            "/home/dev/.kube",
            "/home/dev/.cargo",
            "/opt/other/.ssh",
            "/srv/secrets.json",
        ] {
            assert!(!root_admitted(Path::new(root), &protected), "root {root}");
        }
        for root in [
            "/srv/ws",
            "/home/dev/src/app",
            "/srv/state/workspace",
            "/srv/state/workspace/sub",
        ] {
            assert!(root_admitted(Path::new(root), &protected), "root {root}");
        }
    }

    #[test]
    fn caller_env_overlay_falls_back_to_ask() {
        let args = vec!["status".to_owned()];
        let protected = protected();
        let candidate = ExecCandidate {
            kind: CommandKind::Structured,
            requested_program: "git",
            args: &args,
            elevated: false,
            executables: &[Path::new("/usr/bin/git")],
            workspace_root: Some(Path::new("/srv/ws")),
            cwd: None,
            has_caller_env: true,
            protected: &protected,
        };
        let admission = exec_admission(
            AccessPreset::Developer,
            &candidate,
            &capabilities(EnforcementTier::Full),
        );
        assert_eq!(admission.tags, [TAG_SAFE_DEV_COMMAND]);
        assert_eq!(admission.sandbox_root, None);
    }

    #[test]
    fn auto_run_profile_keeps_the_workspace_read_only() {
        let profile = sandbox_profile("/srv/ws");
        assert!(!profile.workspace_writable);
        assert_eq!(profile.workspace_root, Path::new("/srv/ws"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_home_and_daemon_dirs_are_resolved_before_comparison() {
        use std::os::unix::fs::symlink;
        let base = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(base.path()).unwrap();
        let real_home = base.join("real-home");
        std::fs::create_dir_all(real_home.join(".ssh")).unwrap();
        std::fs::create_dir_all(real_home.join("src/app")).unwrap();
        let home_link = base.join("home-link");
        symlink(&real_home, &home_link).unwrap();
        let vault = base.join("vault");
        std::fs::create_dir_all(vault.join("aws")).unwrap();
        symlink(vault.join("aws"), real_home.join(".aws")).unwrap();

        let daemon = base.join("daemon");
        let mut paths = OwnMeshPaths::for_base(&daemon);
        let real_config = base.join("real-config");
        std::fs::create_dir_all(real_config.join("proj")).unwrap();
        paths.config_dir = base.join("config-link");
        symlink(&real_config, &paths.config_dir).unwrap();
        std::fs::create_dir_all(&paths.runtime_dir).unwrap();
        std::fs::create_dir_all(paths.state_dir.join("keys")).unwrap();
        std::fs::create_dir_all(paths.state_dir.join("workspace")).unwrap();
        let escape = paths.state_dir.join("workspace/escape");
        symlink(paths.state_dir.join("keys"), &escape).unwrap();

        let protected = ProtectedTrees::new(&paths, Some(&home_link));
        for root in [
            real_home.clone(),
            real_home.join(".ssh"),
            home_link.join(".ssh"),
            vault.clone(),
            vault.join("aws"),
            real_config.clone(),
            real_config.join("proj"),
            paths.runtime_dir.clone(),
            escape,
        ] {
            assert!(
                !root_admitted(&root, &protected),
                "root {} must be refused",
                root.display()
            );
        }
        assert!(root_admitted(&real_home.join("src/app"), &protected));
        assert!(root_admitted(
            &paths.state_dir.join("workspace"),
            &protected
        ));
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
