//! Bounded reads and owner-only atomic writes for config, policy, and journal files.

use crate::error::{ConfigError, ConfigResult};
use ownmesh_persist::write_atomically_with;
use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Largest config, policy, or transaction-journal file read or written (1 MiB).
///
/// Real files are a few kilobytes. The cap keeps a hostile or runaway file
/// from exhausting memory in a process that loads these files at startup.
pub(crate) const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

fn io_error(path: &Path, source: std::io::Error) -> ConfigError {
    ConfigError::Io {
        path: Some(path.to_path_buf()),
        source,
    }
}

/// Read a UTF-8 file of at most [`MAX_CONFIG_FILE_BYTES`].
///
/// The length is checked on the open handle, and the read itself is capped at
/// the limit plus one byte, so a file that grows after the check cannot read
/// past the limit either.
pub(crate) fn read_to_string_limited(path: &Path) -> ConfigResult<String> {
    let file = File::open(path).map_err(|source| io_error(path, source))?;
    let len = file
        .metadata()
        .map_err(|source| io_error(path, source))?
        .len();
    if len > MAX_CONFIG_FILE_BYTES {
        return Err(too_large(path));
    }
    let mut text = String::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|source| io_error(path, source))?;
    if text.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(too_large(path));
    }
    Ok(text)
}

/// [`read_to_string_limited`], with a missing file reported as `None`.
pub(crate) fn read_optional_to_string_limited(path: &Path) -> ConfigResult<Option<String>> {
    match read_to_string_limited(path) {
        Ok(text) => Ok(Some(text)),
        Err(ConfigError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Refuse to write `len` bytes that the bounded reader would later reject.
pub(crate) fn ensure_writable_len(len: usize, path: &Path) -> ConfigResult<()> {
    if len as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(too_large(path));
    }
    Ok(())
}

fn too_large(path: &Path) -> ConfigError {
    ConfigError::Validation {
        message: format!(
            "{} exceeds the {MAX_CONFIG_FILE_BYTES}-byte limit for config files",
            path.display()
        ),
    }
}

/// Atomically replace `path` with a file that only the owner can access.
///
/// On Unix the temporary file is restricted to `0600` through its open handle
/// before any data is written, so the published file never has wider access
/// and no path-based `chmod` can race a rename. Other platforms rely on the
/// owner-only directory ACLs of the config layout.
pub(crate) fn write_owner_only_atomically(path: &Path, data: &[u8]) -> ConfigResult<()> {
    write_atomically_with(path, data, |file| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(())
        }
    })
    .map_err(|source| io_error(path, source))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn limit() -> usize {
        usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap()
    }

    #[test]
    fn read_limit_is_inclusive() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, vec![b'a'; limit()]).unwrap();
        assert_eq!(read_to_string_limited(&path).unwrap().len(), limit());
        std::fs::write(&path, vec![b'a'; limit() + 1]).unwrap();
        let err = read_to_string_limited(&path).unwrap_err();
        assert!(matches!(err, ConfigError::Validation { .. }), "{err}");
    }

    #[test]
    fn missing_file_is_none_but_other_errors_surface() {
        let dir = tempdir().unwrap();
        assert!(read_optional_to_string_limited(&dir.path().join("absent"))
            .unwrap()
            .is_none());
        // Reading a directory is an IO error, not "missing".
        assert!(read_optional_to_string_limited(dir.path()).is_err());
    }

    /// `/dev/zero` reports length 0, so only the capped read stops it. This is
    /// the shape of a file that grows after the metadata check.
    #[cfg(unix)]
    #[test]
    fn read_is_capped_even_when_metadata_understates_the_size() {
        let err = read_to_string_limited(Path::new("/dev/zero")).unwrap_err();
        assert!(matches!(err, ConfigError::Validation { .. }), "{err}");
    }

    #[test]
    fn writes_beyond_the_read_limit_are_refused() {
        let path = Path::new("config.toml");
        ensure_writable_len(limit(), path).unwrap();
        assert!(ensure_writable_len(limit() + 1, path).is_err());
    }
}
