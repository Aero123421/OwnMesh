//! Platform endpoint paths for the local IPC bus.
//!
//! Endpoint resolution is a pure function of `(runtime_dir, bus)` so every
//! producer and consumer — CLI, TUI, daemon, updater, session supervisor —
//! derives the identical endpoint without consulting the filesystem.
//!
//! Two platform limits are enforced here rather than deferred to `bind`:
//!
//! - Unix pathname sockets cannot exceed `sockaddr_un::sun_path`. A runtime
//!   directory can be a perfectly valid owner-controlled directory whose
//!   derived socket pathname is nevertheless unbindable, so default endpoints
//!   fall back to a deterministic short owner-scoped pathname and explicitly
//!   configured paths are rejected with the required reduction.
//! - Windows named pipes are scoped by a cryptographic digest of the
//!   normalized runtime directory so distinct installations never share a pipe.

use crate::{IpcError, IpcResult};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Domain separator for endpoint key derivation. Bump with any change to the
/// hashed input so a key change is deliberate and reviewable.
const ENDPOINT_KEY_DOMAIN: &[u8] = b"ownmesh/ipc-endpoint/v1\0";

/// Logical IPC bus kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcBus {
    /// User-level `ownmeshd` bus used by CLI/TUI/session-host.
    Daemon,
    /// Persistent unprivileged PTY session supervisor; local IPC only.
    SessionSupervisor,
    /// Privileged broker bus (separate endpoint; not opened by default here).
    Privileged,
}

impl IpcBus {
    /// Stable file / pipe suffix.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::Daemon => "daemon",
            Self::SessionSupervisor => "session-supervisor",
            Self::Privileged => "privileged",
        }
    }

    /// Compact bus tag used by the shortened Unix fallback pathname, where every
    /// byte counts against `sun_path`. Distinct from [`Self::suffix`] only in
    /// length; the mapping stays injective.
    #[must_use]
    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Daemon => "d",
            Self::SessionSupervisor => "s",
            Self::Privileged => "p",
        }
    }
}

/// Unix pathname-socket helpers.
#[cfg(unix)]
mod unix_limits {
    /// Bytes usable by a pathname socket address, excluding the NUL terminator.
    ///
    /// Derived from the platform `sockaddr_un` layout (108 on Linux, 104 on
    /// macOS) rather than a hard-coded constant, and reduced by one because
    /// `SocketAddr::from_pathname` requires room for the terminator.
    pub const MAX_SOCKET_PATH_BYTES: usize = std::mem::size_of::<libc::sockaddr_un>()
        - std::mem::offset_of!(libc::sockaddr_un, sun_path)
        - 1;

    // Guard the layout arithmetic on every supported target at compile time:
    // a nonsensical capacity would otherwise silently disable the fallback.
    const _: () = assert!(
        MAX_SOCKET_PATH_BYTES >= 92 && MAX_SOCKET_PATH_BYTES <= 128,
        "unexpected sockaddr_un::sun_path capacity"
    );

    /// Encoded length of `path` as the OS will pass it to `bind`/`connect`.
    #[must_use]
    pub fn encoded_len(path: &std::path::Path) -> usize {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().len()
    }
}

#[cfg(unix)]
use unix_limits::{encoded_len, MAX_SOCKET_PATH_BYTES};

/// Deterministic owner-scoped root for shortened Unix endpoints.
///
/// Deliberately independent of `TMPDIR` and of any filesystem probe: the
/// listener and every client must derive the same pathname from the same
/// runtime directory even when their environments differ. Custody of this
/// directory is validated at bind time.
#[cfg(unix)]
#[must_use]
pub fn short_socket_root() -> PathBuf {
    PathBuf::from(format!(
        "/tmp/.ownmesh-{}",
        rustix::process::getuid().as_raw()
    ))
}

/// Fully resolved local IPC endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    /// Windows named pipe path (`\\.\pipe\...`).
    NamedPipe(String),
    /// Unix domain socket filesystem path.
    UnixSocket(PathBuf),
}

impl Endpoint {
    /// Render a human-readable endpoint string for status / logs.
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::NamedPipe(name) => name.clone(),
            Self::UnixSocket(path) => path.display().to_string(),
        }
    }

    /// Bytes available to a Unix-domain socket pathname on this platform.
    #[cfg(unix)]
    #[must_use]
    pub const fn unix_path_capacity() -> usize {
        MAX_SOCKET_PATH_BYTES
    }

    /// Verify that this endpoint can be bound and connected on this platform.
    ///
    /// Callers that validate configuration ahead of time (setup, config
    /// validation, `service install`) use this so a guaranteed-unbindable
    /// endpoint is refused with an actionable message instead of surfacing as a
    /// generic disconnected/offline error later.
    ///
    /// # Errors
    ///
    /// Returns [`IpcError::Protocol`] when the endpoint exceeds a platform limit.
    pub fn ensure_bindable(&self) -> IpcResult<()> {
        match self {
            #[cfg(unix)]
            Self::UnixSocket(path) => {
                if encoded_len(path) > MAX_SOCKET_PATH_BYTES {
                    return Err(unix_path_too_long(path));
                }
                Ok(())
            }
            #[cfg(not(unix))]
            Self::UnixSocket(_) => Ok(()),
            Self::NamedPipe(_) => Ok(()),
        }
    }

    /// Resolve the daemon endpoint from `service_socket.path`, or use the default.
    ///
    /// Relative Unix paths are resolved beneath `runtime_dir`. Windows supports
    /// named-pipe overrides only (`pipe:name` or `\\.\pipe\name`); filesystem
    /// socket paths are rejected rather than silently ignored.
    ///
    /// An explicitly configured Unix path is never relocated: an operator named
    /// an exact pathname, so one that cannot be bound is reported with the
    /// required reduction instead of being silently replaced.
    ///
    /// # Errors
    ///
    /// Returns a protocol error for an empty override, an unsupported Windows
    /// path, or a configured Unix path that exceeds the platform socket limit.
    pub fn configured_daemon(runtime_dir: &Path, configured_path: Option<&str>) -> IpcResult<Self> {
        let Some(raw) = configured_path else {
            return Ok(Self::default_for(runtime_dir, IpcBus::Daemon));
        };
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(IpcError::Protocol(
                "service_socket.path must not be empty when configured".into(),
            ));
        }
        #[cfg(unix)]
        {
            let path = PathBuf::from(raw);
            let endpoint = Self::UnixSocket(if path.is_absolute() {
                path
            } else {
                runtime_dir.join(path)
            });
            endpoint.ensure_bindable()?;
            Ok(endpoint)
        }
        #[cfg(windows)]
        {
            if let Some(name) = raw.strip_prefix("pipe:") {
                if name.trim().is_empty() {
                    return Err(IpcError::Protocol(
                        "service_socket.path pipe name must not be empty".into(),
                    ));
                }
                return Ok(Self::NamedPipe(if name.starts_with(r"\\.\pipe\") {
                    name.to_owned()
                } else {
                    format!(r"\\.\pipe\{name}")
                }));
            }
            if raw.starts_with(r"\\.\pipe\") {
                return Ok(Self::NamedPipe(raw.to_owned()));
            }
            Err(IpcError::Protocol(format!(
                "service_socket.path '{raw}' is unsupported on Windows; use pipe:<name> or \\\\.\\pipe\\<name>"
            )))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = runtime_dir;
            Err(IpcError::Protocol(
                "configured service_socket.path is unsupported on this platform".into(),
            ))
        }
    }

    /// Build the default endpoint for `bus` under `runtime_dir`.
    ///
    /// On Windows this returns a named pipe scoped by a cryptographic digest of
    /// the normalized runtime directory, so distinct installations and concurrent
    /// test instances never share a pipe. On Unix it uses
    /// `{runtime_dir}/ownmesh-{bus}.sock`, falling back to a deterministic short
    /// owner-scoped pathname when that would exceed `sun_path`.
    #[must_use]
    pub fn default_for(runtime_dir: &Path, bus: IpcBus) -> Self {
        #[cfg(windows)]
        {
            Self::NamedPipe(format!(
                r"\\.\pipe\ownmesh-{}-{}",
                bus.suffix(),
                windows_runtime_key(runtime_dir)
            ))
        }
        #[cfg(not(windows))]
        {
            let direct = runtime_dir.join(format!("ownmesh-{}.sock", bus.suffix()));
            #[cfg(unix)]
            if encoded_len(&direct) > MAX_SOCKET_PATH_BYTES {
                return Self::UnixSocket(short_unix_socket_path(runtime_dir, bus));
            }
            Self::UnixSocket(direct)
        }
    }

    /// Named pipe produced by releases before the digest-based runtime key.
    ///
    /// Retained so an upgraded CLI can explain a still-running old daemon
    /// instead of reporting an unexplained offline endpoint.
    #[cfg(windows)]
    #[must_use]
    pub fn legacy_default_for(runtime_dir: &Path, bus: IpcBus) -> Self {
        Self::NamedPipe(format!(
            r"\\.\pipe\ownmesh-{}-{}",
            bus.suffix(),
            legacy_windows_runtime_key(runtime_dir)
        ))
    }

    /// True when `path` is the shortened-endpoint root managed by OwnMesh.
    #[cfg(unix)]
    #[must_use]
    pub fn is_short_socket_root(path: &Path) -> bool {
        path == short_socket_root()
    }
}

/// Deterministic short pathname for a runtime directory that cannot host a
/// bindable socket. Installation isolation is preserved by digesting the requested
/// runtime directory; the bus tag keeps buses distinct without a digest input.
#[cfg(unix)]
fn short_unix_socket_path(runtime_dir: &Path, bus: IpcBus) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;

    let mut hasher = Sha256::new();
    hasher.update(ENDPOINT_KEY_DOMAIN);
    hasher.update(runtime_dir.as_os_str().as_bytes());
    let digest = hasher.finalize();
    let key = hex16(&digest);
    short_socket_root().join(format!("om-{key}-{}.sock", bus.short_tag()))
}

#[cfg(unix)]
fn unix_path_too_long(path: &Path) -> IpcError {
    let len = encoded_len(path);
    let excess = len.saturating_sub(MAX_SOCKET_PATH_BYTES);
    IpcError::Protocol(format!(
        "unix socket path is {len} bytes but this platform binds at most \
         {MAX_SOCKET_PATH_BYTES}; shorten it by {excess} byte(s): {}",
        path.display()
    ))
}

/// Lowercase hex of the first 8 digest bytes (64 bits): collision-negligible for
/// the number of installations one machine can host, and short enough for `sun_path`.
#[cfg(any(unix, windows))]
fn hex16(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    digest.iter().take(8).fold(String::new(), |mut acc, byte| {
        let _ = write!(acc, "{byte:02x}");
        acc
    })
}

/// Digest-based Windows runtime key.
///
/// The input is a normalized *textual* representation only: OwnMesh never
/// resolves a path through reparse points merely to build an endpoint name.
#[cfg(windows)]
fn windows_runtime_key(runtime_dir: &Path) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ENDPOINT_KEY_DOMAIN);
    hasher.update(normalize_windows_path(&runtime_dir.to_string_lossy()).as_bytes());
    let digest = hasher.finalize();
    // 128 bits keeps accidental collision negligible; the full name stays far
    // below the 256-character named-pipe limit.
    format!("{}{}", hex16(&digest), hex16(&digest[8..16]))
}

/// Fingerprint used before the digest key. Reproduced verbatim for migration
/// diagnostics only; never used to bind a new endpoint.
#[cfg(windows)]
fn legacy_windows_runtime_key(runtime_dir: &Path) -> String {
    let raw = runtime_dir.to_string_lossy();
    let key: String = raw
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(40)
        .collect();
    if !key.is_empty() {
        return key;
    }
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    for b in raw.as_bytes() {
        acc = acc
            .wrapping_mul(0x0100_0000_01b3)
            .wrapping_add(u64::from(*b));
    }
    format!("{acc:016x}")
}

/// Normalize the spellings Windows treats as one path, without touching disk.
///
/// Case folding, separator form, redundant separators, verbatim (`\\?\`)
/// prefixes, and trailing separators are all normalized; nothing else is.
#[cfg(windows)]
fn normalize_windows_path(raw: &str) -> String {
    let unified: String = raw
        .chars()
        .map(|c| if c == '/' { '\\' } else { c })
        .collect();

    // `\\?\UNC\server\share` denotes the same object as `\\server\share`.
    let stripped = if let Some(rest) = unified.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = unified.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        unified
    };

    // Keep exactly one leading root marker (`\\` for UNC, `\` for a rooted
    // driveless path) and collapse every other separator run.
    let (root, body) = if let Some(rest) = stripped.strip_prefix(r"\\") {
        (r"\\", rest)
    } else if let Some(rest) = stripped.strip_prefix('\\') {
        (r"\", rest)
    } else {
        ("", stripped.as_str())
    };
    let collapsed = body
        .split('\\')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>()
        .join("\\");
    format!("{root}{collapsed}").to_ascii_lowercase()
}

#[cfg(test)]
mod tests;
