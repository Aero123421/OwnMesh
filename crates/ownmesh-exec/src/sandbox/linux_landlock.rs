//! Landlock ruleset construction (parent) and self-restriction (child).
//!
//! The parent negotiates the kernel ABI (v1–v6), masks every right to what
//! that ABI handles, and opens the allowlisted paths into a ruleset fd before
//! `fork()`. The child then only issues raw syscalls: it adds its own
//! `/proc/self` rules (symlinks that must resolve to the child), sets
//! `PR_SET_NO_NEW_PRIVS`, calls `landlock_restrict_self`, closes the ruleset,
//! and loads the seccomp filter, all strictly before `execve`/`fexecve`.

use super::linux_seccomp;
use super::{NetworkPolicy, SandboxProfile};
use crate::{ExecError, ExecResult};
use nix::libc;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;
const RULE_NET_PORT: u32 = 2;

pub(crate) const FS_EXECUTE: u64 = 1 << 0;
pub(crate) const FS_WRITE_FILE: u64 = 1 << 1;
pub(crate) const FS_READ_FILE: u64 = 1 << 2;
pub(crate) const FS_READ_DIR: u64 = 1 << 3;
pub(crate) const FS_REFER: u64 = 1 << 13;
pub(crate) const FS_TRUNCATE: u64 = 1 << 14;
pub(crate) const FS_IOCTL_DEV: u64 = 1 << 15;
const NET_BIND_TCP: u64 = 1 << 0;
const NET_CONNECT_TCP: u64 = 1 << 1;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const SCOPE_SIGNAL: u64 = 1 << 1;

/// Read-only system trees granted read + execute.
const SYSTEM_READ_EXEC: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/etc",
    "/opt",
    "/nix/store",
    "/run/current-system/sw",
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/loadavg",
    "/sys/devices/system/cpu",
    "/sys/fs/cgroup",
];
/// Toolchain trees beneath `$HOME` (never `~/.cargo` wholesale: it holds
/// registry credentials).
const HOME_TOOLCHAINS: &[&str] = &[".rustup", ".cargo/registry", ".cargo/git", ".nvm/versions"];
/// Individual user config files tools treat EACCES on as fatal (git). Never
/// the `~/.config/git` directory: it may hold a `credentials` store.
const HOME_READ_FILES: &[&str] = &[
    ".gitconfig",
    ".config/git/config",
    ".config/git/ignore",
    ".config/git/attributes",
];
const DEV_READ_WRITE: &[&str] = &["/dev/null", "/dev/zero", "/dev/full"];
const DEV_READ: &[&str] = &["/dev/urandom", "/dev/random"];

/// Filesystem rights handled by `abi` (best-effort negotiation).
#[must_use]
pub(crate) const fn handled_fs(abi: u32) -> u64 {
    let mut rights = (1 << 13) - 1; // v1: EXECUTE..=MAKE_SYM
    if abi >= 2 {
        rights |= FS_REFER;
    }
    if abi >= 3 {
        rights |= FS_TRUNCATE;
    }
    if abi >= 5 {
        rights |= FS_IOCTL_DEV;
    }
    rights
}

/// TCP rights handled for `network` under `abi` (v4+).
#[must_use]
pub(crate) const fn handled_net(abi: u32, network: NetworkPolicy) -> u64 {
    if abi < 4 || matches!(network, NetworkPolicy::Unrestricted) {
        return 0;
    }
    NET_BIND_TCP | NET_CONNECT_TCP
}

/// IPC scopes applied under `abi` (v6+).
#[must_use]
pub(crate) const fn scoped(abi: u32, network: NetworkPolicy) -> u64 {
    if abi < 6 {
        return 0;
    }
    match network {
        NetworkPolicy::Unrestricted => SCOPE_SIGNAL,
        _ => SCOPE_SIGNAL | SCOPE_ABSTRACT_UNIX_SOCKET,
    }
}

/// Rights that are valid on a non-directory rule.
#[must_use]
pub(crate) const fn file_only(abi: u32) -> u64 {
    handled_fs(abi) & (FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV)
}

/// Rights on the workspace root: read-only unless the profile opts into
/// writes (writes otherwise land only in the private `TMPDIR`).
const fn workspace_rights(profile: &SandboxProfile, abi: u32) -> u64 {
    if profile.workspace_writable {
        handled_fs(abi)
    } else {
        (FS_READ_FILE | FS_READ_DIR) & handled_fs(abi)
    }
}

const fn read_exec() -> u64 {
    FS_EXECUTE | FS_READ_FILE | FS_READ_DIR
}

#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C, packed)]
struct NetPortAttr {
    allowed_access: u64,
    port: u64,
}

/// Kernel Landlock ABI, or `None` when Landlock is unsupported or disabled.
#[must_use]
pub(crate) fn abi_version() -> Option<u32> {
    // SAFETY: a NULL attribute with size 0 and the VERSION flag is the
    // documented ABI query; it creates no descriptor and reads no memory.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0 as libc::size_t,
            libc::c_ulong::from(CREATE_RULESET_VERSION),
        )
    };
    u32::try_from(abi).ok().filter(|abi| *abi >= 1)
}

fn add_path_rule(ruleset: RawFd, fd: RawFd, allowed: u64) -> std::io::Result<()> {
    let attr = PathBeneathAttr {
        allowed_access: allowed,
        parent_fd: fd,
    };
    // SAFETY: `attr` is a live, correctly laid out `landlock_path_beneath_attr`
    // and both descriptors are owned by the caller for the duration.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            libc::c_long::from(ruleset),
            libc::c_ulong::from(RULE_PATH_BENEATH),
            std::ptr::addr_of!(attr),
            0 as libc::c_ulong,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn open_path(path: &Path) -> std::io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: `c_path` is a valid NUL-terminated string; O_PATH opens no data.
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by open(2) and is exclusively owned here.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Child-side state, built entirely before `fork()`.
pub(crate) struct ChildSandbox {
    ruleset: OwnedFd,
    /// `/proc/self` and `/dev/fd` resolve per process: opened in the child.
    child_paths: Vec<CString>,
    child_rights: u64,
    filter: Vec<libc::sock_filter>,
}

impl ChildSandbox {
    /// Build the ruleset for `profile` under `abi` with private `tmp`.
    pub(crate) fn build(profile: &SandboxProfile, abi: u32, tmp: &Path) -> ExecResult<Self> {
        if matches!(profile.network, NetworkPolicy::LoopbackProxy { .. }) && abi < 4 {
            return Err(ExecError::Spawn(
                "loopback proxy sandbox requires landlock ABI >= 4 TCP port rules".into(),
            ));
        }
        let filter = linux_seccomp::host_filter(profile.network).ok_or_else(|| {
            ExecError::Spawn("seccomp filter is unavailable for this architecture".into())
        })?;
        let attr = RulesetAttr {
            handled_access_fs: handled_fs(abi),
            handled_access_net: handled_net(abi, profile.network),
            scoped: scoped(abi, profile.network),
        };
        let size = if abi >= 6 {
            std::mem::size_of::<RulesetAttr>()
        } else if abi >= 4 {
            16
        } else {
            8
        };
        // SAFETY: `attr` is valid for `size` bytes, which never exceeds the
        // struct and matches the fields this ABI understands.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::addr_of!(attr),
                size,
                0 as libc::c_ulong,
            )
        };
        let raw = RawFd::try_from(raw).map_err(|_| std::io::Error::last_os_error())?;
        if raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the kernel returned a fresh O_CLOEXEC ruleset descriptor.
        let ruleset = unsafe { OwnedFd::from_raw_fd(raw) };
        let sandbox = Self {
            ruleset,
            child_paths: vec![c"/proc/self".to_owned(), c"/dev/fd".to_owned()],
            child_rights: FS_READ_FILE | FS_READ_DIR,
            filter,
        };
        for (path, rights) in grants(profile) {
            sandbox.grant(&path, rights, abi, true)?;
        }
        sandbox.grant(
            &profile.workspace_root,
            workspace_rights(profile, abi),
            abi,
            false,
        )?;
        sandbox.grant(tmp, handled_fs(abi), abi, false)?;
        if let NetworkPolicy::LoopbackProxy { port } = profile.network {
            let attr = NetPortAttr {
                allowed_access: NET_CONNECT_TCP,
                port: u64::from(port),
            };
            // SAFETY: `attr` is a live `landlock_net_port_attr`; the ruleset
            // descriptor is owned by `sandbox`.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    libc::c_long::from(sandbox.ruleset.as_raw_fd()),
                    libc::c_ulong::from(RULE_NET_PORT),
                    std::ptr::addr_of!(attr),
                    0 as libc::c_ulong,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        Ok(sandbox)
    }

    /// Add one allowlist rule. Optional paths that are missing or unreadable
    /// are skipped; the workspace and private tmp are mandatory.
    fn grant(&self, path: &Path, rights: u64, abi: u32, optional: bool) -> ExecResult<()> {
        let fd = match open_path(path) {
            Ok(fd) => fd,
            Err(error)
                if optional
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) =>
            {
                return Ok(());
            }
            Err(error) => {
                return Err(ExecError::Spawn(format!(
                    "sandbox cannot open {}: {error}",
                    path.display()
                )));
            }
        };
        let stat = rustix::fs::fstat(&fd).map_err(std::io::Error::from)?;
        let is_dir = rustix::fs::FileType::from_raw_mode(stat.st_mode).is_dir();
        let mask = if is_dir {
            rights & handled_fs(abi)
        } else {
            rights & file_only(abi)
        };
        add_path_rule(self.ruleset.as_raw_fd(), fd.as_raw_fd(), mask).map_err(|error| {
            ExecError::Spawn(format!(
                "sandbox rule for {} failed: {error}",
                path.display()
            ))
        })
    }

    /// Apply the sandbox in the forked child. Async-signal-safe: raw syscalls
    /// on parent-allocated data only. Any failure aborts the spawn.
    pub(crate) fn apply_in_child(&self) -> std::io::Result<()> {
        let ruleset = self.ruleset.as_raw_fd();
        for path in &self.child_paths {
            // SAFETY: `path` is a parent-allocated C string; O_PATH opens no data.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if fd >= 0 {
                let added = add_path_rule(ruleset, fd, self.child_rights);
                // SAFETY: `fd` was opened above and is closed exactly once.
                unsafe { libc::close(fd) };
                added?;
            }
        }
        // SAFETY: prctl(PR_SET_NO_NEW_PRIVS) takes integer arguments only.
        // Variadic: every argument must be a full `unsigned long`, or the
        // kernel may see garbage upper bits and reject the call.
        if unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `ruleset` is a live Landlock ruleset descriptor; flags are 0.
        if unsafe {
            libc::syscall(
                libc::SYS_landlock_restrict_self,
                libc::c_long::from(ruleset),
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: closes the child's inherited copy of the ruleset exactly once;
        // the parent's `OwnedFd` is unaffected.
        unsafe { libc::close(ruleset) };
        linux_seccomp::load_in_child(&self.filter)
    }
}

/// Parent-resolved optional allowlist (system, toolchain, devices, extras).
fn grants(profile: &SandboxProfile) -> Vec<(PathBuf, u64)> {
    let device_rw = FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
    let mut out: Vec<(PathBuf, u64)> = SYSTEM_READ_EXEC
        .iter()
        .map(|path| (PathBuf::from(path), read_exec()))
        .collect();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    out.extend(
        crate::user_cli_search_dirs(home.as_deref())
            .into_iter()
            .map(|path| (path, read_exec())),
    );
    if let Some(home) = &home {
        out.extend(
            HOME_TOOLCHAINS
                .iter()
                .map(|sub| (home.join(sub), read_exec())),
        );
        out.extend(
            HOME_READ_FILES
                .iter()
                .map(|sub| (home.join(sub), FS_READ_FILE)),
        );
    }
    out.extend(
        profile
            .read_exec_paths
            .iter()
            .map(|path| (path.clone(), read_exec())),
    );
    out.extend(DEV_READ_WRITE.iter().map(|p| (PathBuf::from(p), device_rw)));
    out.extend(DEV_READ.iter().map(|p| (PathBuf::from(p), FS_READ_FILE)));
    if profile.allow_tty {
        out.push((PathBuf::from("/dev/tty"), device_rw));
        out.push((PathBuf::from("/dev/pts"), device_rw | FS_READ_DIR));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_masks_grow_monotonically_and_match_the_uapi() {
        assert_eq!(handled_fs(1), 0x1fff);
        assert_eq!(handled_fs(2), 0x3fff);
        assert_eq!(handled_fs(3), 0x7fff);
        assert_eq!(handled_fs(4), handled_fs(3));
        assert_eq!(handled_fs(5), 0xffff);
        assert_eq!(handled_fs(6), handled_fs(5));
        for abi in 1..6 {
            assert_eq!(handled_fs(abi) & handled_fs(abi + 1), handled_fs(abi));
        }
    }

    #[test]
    fn network_and_scope_rights_are_negotiated_per_abi() {
        for abi in 1..=3 {
            assert_eq!(handled_net(abi, NetworkPolicy::None), 0);
        }
        assert_eq!(handled_net(4, NetworkPolicy::None), 0b11);
        assert_eq!(
            handled_net(4, NetworkPolicy::LoopbackProxy { port: 1 }),
            0b11
        );
        assert_eq!(handled_net(6, NetworkPolicy::Unrestricted), 0);
        assert_eq!(scoped(5, NetworkPolicy::None), 0);
        assert_eq!(scoped(6, NetworkPolicy::None), 0b11);
        assert_eq!(scoped(6, NetworkPolicy::Unrestricted), SCOPE_SIGNAL);
    }

    #[test]
    fn file_rules_never_carry_directory_rights() {
        for abi in 1..=6 {
            let file = file_only(abi);
            assert_eq!(file & FS_READ_DIR, 0);
            assert_eq!(file & FS_REFER, 0);
            assert_eq!(file & !handled_fs(abi), 0);
        }
        assert_eq!(file_only(1) & FS_TRUNCATE, 0);
        assert_ne!(file_only(5) & FS_IOCTL_DEV, 0);
    }

    #[test]
    fn workspace_is_read_only_unless_the_profile_opts_into_writes() {
        let mut profile = SandboxProfile::workspace("/srv/ws");
        for abi in 1..=6 {
            let rights = workspace_rights(&profile, abi);
            assert_eq!(rights, FS_READ_FILE | FS_READ_DIR, "abi {abi}");
            assert_eq!(rights & (FS_WRITE_FILE | FS_EXECUTE | FS_TRUNCATE), 0);
        }
        profile.workspace_writable = true;
        for abi in 1..=6 {
            assert_eq!(workspace_rights(&profile, abi), handled_fs(abi));
        }
    }

    #[test]
    fn allowlist_excludes_credential_homes_and_gates_tty() {
        let mut profile = SandboxProfile::workspace("/srv/ws");
        let paths: Vec<PathBuf> = grants(&profile).into_iter().map(|(path, _)| path).collect();
        assert!(paths.iter().all(|path| !path.ends_with(".cargo")));
        assert!(paths.iter().all(|path| !path.ends_with(".ssh")));
        assert!(paths.iter().all(|path| !path.ends_with(".git-credentials")));
        assert!(paths.iter().all(|path| !path.ends_with(".config/git")));
        assert!(!paths.contains(&PathBuf::from("/dev/tty")));
        assert!(paths.contains(&PathBuf::from("/dev/null")));
        profile.allow_tty = true;
        assert!(grants(&profile)
            .iter()
            .any(|(path, _)| path == Path::new("/dev/pts")));
    }
}
