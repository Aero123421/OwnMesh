//! Child process environment sanitization and safe base-environment construction.
//!
//! Child processes never inherit the full daemon environment (which may hold
//! secrets, tokens, proxy settings, or loader variables). Instead, execution
//! starts from an explicit allowlist of benign base variables plus a
//! deterministic daemon-constructed `PATH`, overlaid with caller-supplied
//! entries that pass the hard denylist.

use crate::{ExecError, ExecResult};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::hash::BuildHasher;
use std::path::PathBuf;
use tokio::process::Command;

/// Uppercase ASCII prefixes denied for caller-supplied environment variables.
const DENIED_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "BASH_FUNC_",
    "GIT_SSH",
    "GIT_CONFIG_",
    "PYTHON",
    "DBUS_",
    "OWNMESH_",
    "SSL_CERT_",
];

/// Uppercase ASCII exact keys denied for caller-supplied environment variables.
const DENIED_ENV_EXACT: &[&str] = &[
    "PATH",
    "PATHEXT",
    "COMSPEC",
    "SYSTEMROOT",
    "WINDIR",
    "IFS",
    "ENV",
    "BASH_ENV",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "GIT_EXEC_PATH",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_CONFIG",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_ASKPASS",
    "GIT_TEMPLATE_DIR",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "RIPGREP_CONFIG_PATH",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "LESSOPEN",
    "LESSCLOSE",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_HOME",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "XDG_RUNTIME_DIR",
    // Relocating the home, config, data, or cache root makes tools load
    // attacker-chosen dotfiles, plugins, or cached code (`.gitconfig`,
    // `.npmrc`, `.cargo/config.toml`, `%APPDATA%\npm`, ...). Children inherit
    // the daemon's own values through the base allowlist instead.
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SSH_AUTH_SOCK",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
];

/// Safe base environment variables inherited from the daemon process.
///
/// `PATH` is omitted here because it is always constructed deterministically
/// from the daemon service `PATH` plus user-local CLI directories.
const INHERITED_ENV_ALLOWLIST: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "PATHEXT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
];

/// Returns `true` when `key` matches the hard environment variable denylist
/// (case-insensitive ASCII check).
#[must_use]
pub fn is_denied_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    DENIED_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        || (upper.starts_with("CARGO_TARGET_")
            && (upper.ends_with("_RUNNER") || upper.ends_with("_LINKER")))
        || DENIED_ENV_EXACT.iter().any(|denied| upper == *denied)
}

/// Validate caller-supplied environment overrides against the hard denylist and
/// return a deterministically ordered map.
pub fn sanitize_caller_env<S: BuildHasher>(
    env: &HashMap<String, String, S>,
) -> ExecResult<BTreeMap<String, String>> {
    let mut entries: Vec<(&str, &str)> = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    entries.sort_unstable_by_key(|(key, _)| *key);

    let mut sanitized = BTreeMap::new();
    for (key, value) in entries {
        if key.is_empty() || key.contains('=') || key.contains('\0') {
            return Err(ExecError::Spawn(format!(
                "invalid environment variable name: {key:?}"
            )));
        }
        if value.contains('\0') {
            return Err(ExecError::Spawn(format!(
                "invalid environment variable value for '{key}': contains NUL byte"
            )));
        }
        if is_denied_env_key(key) {
            return Err(ExecError::Spawn(format!(
                "environment variable '{key}' is denied by execution policy"
            )));
        }
        sanitized.insert(key.to_owned(), value.to_owned());
    }
    Ok(sanitized)
}

fn is_allowed_inherited_env_key(key: &str) -> bool {
    INHERITED_ENV_ALLOWLIST
        .iter()
        .any(|allowed| key.eq_ignore_ascii_case(allowed))
}

fn daemon_child_path() -> Option<OsString> {
    #[cfg_attr(windows, allow(unused_mut))]
    let mut dirs: Vec<PathBuf> =
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()).collect();
    #[cfg(not(windows))]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        for dir in crate::user_cli_search_dirs(home.as_deref()) {
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    if dirs.is_empty() {
        return None;
    }
    std::env::join_paths(&dirs).ok()
}

/// Build the complete child process environment: explicit safe inherited base
/// allowlist + deterministic daemon-constructed `PATH` + sanitized caller env.
pub(crate) fn build_sanitized_env<S: BuildHasher>(
    caller_env: &HashMap<String, String, S>,
) -> ExecResult<BTreeMap<OsString, OsString>> {
    let caller = sanitize_caller_env(caller_env)?;
    let mut env_map: BTreeMap<OsString, OsString> = BTreeMap::new();

    for (key, value) in std::env::vars_os() {
        if key.to_str().is_some_and(is_allowed_inherited_env_key) {
            env_map.insert(key, value);
        }
    }

    if let Some(path) = daemon_child_path() {
        env_map.insert(OsString::from("PATH"), path);
    }

    for (key, value) in caller {
        #[cfg(windows)]
        env_map.retain(|existing, _| {
            !existing
                .to_str()
                .is_some_and(|s| s.eq_ignore_ascii_case(&key))
        });
        env_map.insert(OsString::from(key), OsString::from(value));
    }

    Ok(env_map)
}

/// Clear inherited environment on `cmd` and populate the sanitized child
/// environment.
pub(crate) fn apply_sanitized_env<S: BuildHasher>(
    cmd: &mut Command,
    caller_env: &HashMap<String, String, S>,
) -> ExecResult<()> {
    let env_map = build_sanitized_env(caller_env)?;
    cmd.env_clear();
    cmd.envs(env_map);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denylist_blocks_bash_func_windows_system_and_cargo_wrappers() {
        for key in [
            "BASH_FUNC_git%%",
            "bash_func_ls%%",
            "COMSPEC",
            "comspec",
            "SYSTEMROOT",
            "WINDIR",
            "RUSTC",
            "RUSTC_WORKSPACE_WRAPPER",
            "CARGO_BUILD_RUSTC",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        ] {
            assert!(is_denied_env_key(key), "expected {key} to be denied");
            let env = HashMap::from([(key.to_owned(), "evil".to_owned())]);
            assert!(
                sanitize_caller_env(&env).is_err(),
                "sanitize_caller_env must reject {key}"
            );
        }
    }

    #[test]
    fn denylist_blocks_tool_program_hooks_and_build_flag_overrides() {
        for key in [
            "GIT_CONFIG",
            "GIT_EXTERNAL_DIFF",
            "GIT_PAGER",
            "GIT_EDITOR",
            "GIT_SEQUENCE_EDITOR",
            "GIT_ASKPASS",
            "GIT_TEMPLATE_DIR",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "git_external_diff",
            "RIPGREP_CONFIG_PATH",
            "CARGO_HOME",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "LESSOPEN",
            "LESSCLOSE",
            "PAGER",
            "EDITOR",
            "VISUAL",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER",
            "cargo_target_aarch64_apple_darwin_linker",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER",
        ] {
            assert!(is_denied_env_key(key), "expected {key} to be denied");
            let env = HashMap::from([(key.to_owned(), "evil".to_owned())]);
            assert!(
                sanitize_caller_env(&env).is_err(),
                "sanitize_caller_env must reject {key}"
            );
        }
        for key in ["RUST_LOG", "CARGO_TERM_COLOR", "GIT_AUTHOR_NAME", "LESS"] {
            assert!(!is_denied_env_key(key), "{key} must stay allowed");
        }
    }

    #[test]
    fn denylist_blocks_interpreter_loader_and_home_relocation() {
        for key in [
            "PERL5LIB",
            "PERL5OPT",
            "RUBYLIB",
            "RUBYOPT",
            "NODE_PATH",
            "NODE_EXTRA_CA_CERTS",
            "JAVA_TOOL_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            "HOME",
            "home",
            "USERPROFILE",
            "APPDATA",
            "LocalAppData",
        ] {
            assert!(is_denied_env_key(key), "expected {key} to be denied");
            let env = HashMap::from([(key.to_owned(), "evil".to_owned())]);
            assert!(
                sanitize_caller_env(&env).is_err(),
                "sanitize_caller_env must reject {key}"
            );
        }
    }

    #[test]
    fn inherited_home_survives_while_caller_home_is_refused() {
        let env = build_sanitized_env(&HashMap::<String, String>::new()).unwrap();
        for key in ["HOME", "APPDATA", "LOCALAPPDATA"] {
            assert_eq!(
                env.get(std::ffi::OsStr::new(key)),
                std::env::var_os(key).as_ref(),
                "the daemon's own {key} stays in the child base environment"
            );
            let overlay = HashMap::from([(key.to_owned(), "/tmp/attacker".to_owned())]);
            assert!(build_sanitized_env(&overlay).is_err(), "{key}");
        }
    }

    #[test]
    fn sanitize_caller_env_rejects_nul_in_value() {
        let env = HashMap::from([("SAFE_KEY".to_owned(), "ok\0evil".to_owned())]);
        assert!(sanitize_caller_env(&env).is_err());
    }
}
