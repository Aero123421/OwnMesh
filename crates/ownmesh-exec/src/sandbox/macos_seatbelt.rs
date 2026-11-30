//! Seatbelt (SBPL) profile generation for `/usr/bin/sandbox-exec`.
//!
//! Pure string generation, compiled and tested on every platform. SBPL is
//! last-match-wins, so the profile is ordered: `(deny default)`, allowlist,
//! then a trailing denylist that no earlier allow can override (OwnMesh
//! custody paths, credential homes, execution traps, risky fcntl/ioctl).

use super::{NetworkPolicy, SandboxProfile};
use crate::{ExecError, ExecResult};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Absolute path of the Seatbelt launcher.
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

const SYSTEM_READ_EXEC: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library/Developer/CommandLineTools",
    "/Applications/Xcode.app/Contents/Developer",
    "/opt/homebrew",
    "/private/etc",
    "/private/var/db/timezone",
];

/// OwnMesh custody paths relative to `$HOME`.
const OWNMESH_HOME_CUSTODY: &[&str] = &[
    "Library/Application Support/OwnMesh",
    "Library/Caches/OwnMesh",
    ".config/ownmesh",
];
/// Machine-wide OwnMesh custody paths.
const OWNMESH_SYSTEM_CUSTODY: &[&str] = &[
    "/Library/Application Support/OwnMesh/broker",
    "/private/var/run/ownmesh",
];
/// Credential stores relative to `$HOME`.
const CREDENTIAL_HOMES: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", "Library/Keychains"];
/// Workspace-relative execution-trap trees (writes trigger later execution).
const TRAP_TREES: &[&str] = &[
    ".git/hooks",
    ".vscode",
    ".claude",
    ".cursor",
    ".ownmesh",
    ".direnv",
    ".cargo",
];
/// Workspace-relative execution-trap files.
const TRAP_FILES: &[&str] = &[
    ".git/config",
    ".gitmodules",
    ".envrc",
    "Makefile",
    "GNUmakefile",
];

/// Host facts the generator needs beyond the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltContext {
    pub home: PathBuf,
    pub private_tmp: PathBuf,
}

/// Map `/tmp`, `/var`, and `/etc` to their `/private` targets so rules match
/// the canonical paths the kernel reports.
#[must_use]
pub fn canonical_macos_path(path: &Path) -> PathBuf {
    for alias in ["/tmp", "/var", "/etc"] {
        if let Ok(rest) = path.strip_prefix(alias) {
            return Path::new("/private")
                .join(alias.trim_start_matches('/'))
                .join(rest);
        }
    }
    path.to_path_buf()
}

fn quote(path: &Path) -> ExecResult<String> {
    let text = path.to_str().ok_or_else(|| {
        ExecError::Spawn(format!("seatbelt path is not UTF-8: {}", path.display()))
    })?;
    if text.chars().any(char::is_control) {
        return Err(ExecError::Spawn(
            "seatbelt path contains control characters".into(),
        ));
    }
    Ok(format!(
        "\"{}\"",
        text.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn subpath(path: &Path) -> ExecResult<String> {
    Ok(format!("(subpath {})", quote(&canonical_macos_path(path))?))
}

fn literal(path: &Path) -> ExecResult<String> {
    Ok(format!("(literal {})", quote(&canonical_macos_path(path))?))
}

/// Generate the SBPL policy text for `profile`.
pub fn seatbelt_profile(profile: &SandboxProfile, context: &SeatbeltContext) -> ExecResult<String> {
    profile.validate()?;
    let workspace = &profile.workspace_root;
    let mut out = String::from(
        "(version 1)\n(deny default)\n(allow process-fork)\n\
         (allow signal (target same-sandbox))\n(allow process-info* (target same-sandbox))\n\
         (allow sysctl-read)\n(allow file-read-metadata)\n\
         (allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n",
    );
    let mut read_exec: Vec<PathBuf> = SYSTEM_READ_EXEC.iter().map(PathBuf::from).collect();
    read_exec.extend(profile.read_exec_paths.iter().cloned());
    for tool in [".cargo/bin", ".rustup", ".nvm/versions", ".local/bin"] {
        read_exec.push(context.home.join(tool));
    }
    for path in &read_exec {
        let rule = subpath(path)?;
        writeln!(
            out,
            "(allow file-read* {rule})\n(allow process-exec {rule})"
        )
        .expect("writing to String cannot fail");
    }
    for device in ["/dev/null", "/dev/zero", "/dev/dtracehelper"] {
        writeln!(
            out,
            "(allow file-read* file-write-data {})",
            literal(Path::new(device))?
        )
        .expect("writing to String cannot fail");
    }
    for device in ["/dev/urandom", "/dev/random"] {
        writeln!(out, "(allow file-read* {})", literal(Path::new(device))?)
            .expect("writing to String cannot fail");
    }
    // A read-only workspace gets neither writes nor exec (matching Landlock);
    // writes then land only in the private tmp.
    let mut writable = vec![&context.private_tmp];
    if profile.workspace_writable {
        writable.insert(0, workspace);
    } else {
        writeln!(out, "(allow file-read* {})", subpath(workspace)?)
            .expect("writing to String cannot fail");
    }
    for path in writable {
        let rule = subpath(path)?;
        writeln!(
            out,
            "(allow file-read* file-write* {rule})\n(allow process-exec {rule})"
        )
        .expect("writing to String cannot fail");
    }
    match profile.network {
        NetworkPolicy::None => out.push_str("(deny network*)\n"),
        NetworkPolicy::LoopbackProxy { port } => {
            writeln!(
                out,
                "(deny network*)\n(allow network-outbound (remote ip \"localhost:{port}\"))"
            )
            .expect("writing to String cannot fail");
        }
        NetworkPolicy::Unrestricted => out.push_str("(allow network*)\n"),
    }
    out.push_str(";; trailing denylist: last match wins in SBPL\n");
    let mut protected: Vec<PathBuf> = OWNMESH_HOME_CUSTODY
        .iter()
        .chain(CREDENTIAL_HOMES)
        .map(|sub| context.home.join(sub))
        .collect();
    protected.extend(OWNMESH_SYSTEM_CUSTODY.iter().map(PathBuf::from));
    for path in &protected {
        writeln!(out, "(deny file-read* file-write* {})", subpath(path)?)
            .expect("writing to String cannot fail");
    }
    for tree in TRAP_TREES {
        writeln!(
            out,
            "(deny file-write* {})",
            subpath(&workspace.join(tree))?
        )
        .expect("writing to String cannot fail");
    }
    for file in TRAP_FILES {
        writeln!(
            out,
            "(deny file-write* {})",
            literal(&workspace.join(file))?
        )
        .expect("writing to String cannot fail");
    }
    // Renaming or unlinking a trap's ancestor would let the command recreate
    // the trap path outside the deny rules above.
    for ancestor in trap_ancestors(workspace) {
        writeln!(out, "(deny file-write-unlink {})", literal(&ancestor)?)
            .expect("writing to String cannot fail");
    }
    out.push_str(
        "(deny system-fcntl (fcntl-command F_MAKECOMPRESSED F_TRANSFEREXTENTS))\n\
         (deny file-ioctl (ioctl-command TIOCSTI))\n",
    );
    Ok(out)
}

/// The workspace root and every directory between it and a trap path.
fn trap_ancestors(workspace: &Path) -> Vec<PathBuf> {
    let mut ancestors = vec![workspace.to_path_buf()];
    for trap in TRAP_TREES.iter().chain(TRAP_FILES) {
        let mut current = workspace.to_path_buf();
        let parts: Vec<&str> = trap.split('/').collect();
        for part in &parts {
            current.push(part);
            if !ancestors.contains(&current) {
                ancestors.push(current.clone());
            }
        }
    }
    ancestors
}

/// `sandbox-exec -p <policy> -- <program> <args…>`.
#[must_use]
pub fn sandbox_exec_argv(policy: &str, program: &str, arguments: &[String]) -> Vec<String> {
    let mut argv = vec![
        SANDBOX_EXEC.to_owned(),
        "-p".to_owned(),
        policy.to_owned(),
        "--".to_owned(),
        program.to_owned(),
    ];
    argv.extend_from_slice(arguments);
    argv
}

/// macOS host report: the generator exists but per-command launch wiring is
/// not enabled in this build, so policy must not treat commands as confined.
#[cfg(target_os = "macos")]
pub(crate) fn host_capabilities() -> super::SandboxCapabilities {
    super::SandboxCapabilities {
        platform: "macos".into(),
        mechanism: "seatbelt".into(),
        tier: super::EnforcementTier::Unavailable,
        landlock_abi: None,
        seccomp_filter: false,
        network: super::NetworkConfinement::None,
        gaps: vec![format!(
            "seatbelt profiles are generated but {SANDBOX_EXEC} launch wiring is not enabled"
        )],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> SeatbeltContext {
        SeatbeltContext {
            home: PathBuf::from("/Users/dev"),
            private_tmp: PathBuf::from("/tmp/ownmesh-sbx-1"),
        }
    }

    fn generate(network: NetworkPolicy) -> String {
        let mut profile = SandboxProfile::workspace("/Users/dev/src/app");
        profile.network = network;
        seatbelt_profile(&profile, &context()).unwrap()
    }

    #[test]
    fn denylist_trails_every_allow_and_starts_from_deny_default() {
        let policy = generate(NetworkPolicy::None);
        assert!(policy.starts_with("(version 1)\n(deny default)\n"));
        let last_allow = policy.rfind("(allow").unwrap();
        let first_custody_deny = policy.find("(deny file-read* file-write*").unwrap();
        assert!(
            first_custody_deny > last_allow,
            "custody denies must trail allows"
        );
    }

    #[test]
    fn ownmesh_custody_and_credential_homes_are_denied() {
        let policy = generate(NetworkPolicy::None);
        for path in [
            "/Users/dev/Library/Application Support/OwnMesh",
            "/Users/dev/Library/Caches/OwnMesh",
            "/Users/dev/.config/ownmesh",
            "/Library/Application Support/OwnMesh/broker",
            "/private/var/run/ownmesh",
            "/Users/dev/.ssh",
            "/Users/dev/.aws",
            "/Users/dev/.gnupg",
            "/Users/dev/.kube",
            "/Users/dev/Library/Keychains",
        ] {
            assert!(
                policy.contains(&format!(
                    "(deny file-read* file-write* (subpath \"{path}\"))"
                )),
                "missing custody deny for {path}"
            );
        }
    }

    #[test]
    fn execution_traps_and_their_ancestors_are_protected() {
        let policy = generate(NetworkPolicy::None);
        assert!(policy.contains("(deny file-write* (subpath \"/Users/dev/src/app/.git/hooks\"))"));
        assert!(policy.contains("(deny file-write* (literal \"/Users/dev/src/app/.git/config\"))"));
        for ancestor in ["/Users/dev/src/app", "/Users/dev/src/app/.git"] {
            assert!(policy.contains(&format!(
                "(deny file-write-unlink (literal \"{ancestor}\"))"
            )));
        }
        assert!(policy.contains("F_MAKECOMPRESSED F_TRANSFEREXTENTS"));
        assert!(policy.contains("(ioctl-command TIOCSTI)"));
    }

    #[test]
    fn read_only_workspace_is_omitted_from_write_and_exec_allowlists() {
        let workspace = "(subpath \"/Users/dev/src/app\")";
        let read_only = generate(NetworkPolicy::None);
        assert!(read_only.contains(&format!("(allow file-read* {workspace})")));
        assert!(!read_only.contains(&format!("file-write* {workspace}")));
        assert!(!read_only.contains(&format!("(allow process-exec {workspace})")));
        let mut profile = SandboxProfile::workspace("/Users/dev/src/app");
        profile.workspace_writable = true;
        let writable = seatbelt_profile(&profile, &context()).unwrap();
        assert!(writable.contains(&format!("(allow file-read* file-write* {workspace})")));
        assert!(writable.contains(&format!("(allow process-exec {workspace})")));
    }

    #[test]
    fn temp_paths_are_canonicalized_to_private() {
        let policy = generate(NetworkPolicy::None);
        assert!(policy
            .contains("(allow file-read* file-write* (subpath \"/private/tmp/ownmesh-sbx-1\"))"));
        assert!(!policy.contains("\"/tmp/"));
        assert_eq!(
            canonical_macos_path(Path::new("/var/folders/x")),
            Path::new("/private/var/folders/x")
        );
        assert_eq!(
            canonical_macos_path(Path::new("/tmpfoo")),
            Path::new("/tmpfoo")
        );
    }

    #[test]
    fn network_modes_are_offline_proxy_or_open() {
        let offline = generate(NetworkPolicy::None);
        assert!(offline.contains("(deny network*)"));
        assert!(!offline.contains("network-outbound"));
        let proxy = generate(NetworkPolicy::LoopbackProxy { port: 3128 });
        assert!(proxy.contains("(allow network-outbound (remote ip \"localhost:3128\"))"));
        assert!(generate(NetworkPolicy::Unrestricted).contains("(allow network*)"));
    }

    #[test]
    fn quoting_escapes_and_rejects_control_characters() {
        let mut profile = SandboxProfile::workspace("/Users/dev/a\"b");
        let policy = seatbelt_profile(&profile, &context()).unwrap();
        assert!(policy.contains("/Users/dev/a\\\"b"));
        profile.workspace_root = PathBuf::from("/Users/dev/a\nb");
        assert!(seatbelt_profile(&profile, &context()).is_err());
    }

    #[test]
    fn sandbox_exec_argv_separates_policy_from_command() {
        let argv = sandbox_exec_argv("(version 1)", "/usr/bin/git", &["status".into()]);
        assert_eq!(
            argv,
            [
                SANDBOX_EXEC,
                "-p",
                "(version 1)",
                "--",
                "/usr/bin/git",
                "status"
            ]
        );
    }
}
