//! Filesystem primitives for self-update staging (no symlink following).

use crate::error::{UpdateError, UpdateResult};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::Path;

/// `true` for an existing regular file; `false` when absent. Symlinks and
/// non-files are refused via `symlink_metadata` (never followed).
pub(crate) fn existing_regular_file(path: &Path) -> UpdateResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(UpdateError::Install(format!(
            "refusing symlink or non-file install target {}",
            path.display()
        ))),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(UpdateError::Install(format!(
            "inspect {}: {err}",
            path.display()
        ))),
    }
}

/// Create a fresh staging directory (`0700` on Unix); an existing path is refused.
pub(crate) fn create_private_dir(path: &Path) -> UpdateResult<()> {
    #[cfg(unix)]
    let builder = {
        let mut builder = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    builder
        .create(path)
        .map_err(|err| UpdateError::Install(format!("create staging {}: {err}", path.display())))
}

pub(crate) fn sha256_file(path: &Path) -> UpdateResult<String> {
    let mut file = fs::File::open(path)
        .map_err(|err| UpdateError::Install(format!("open backup {}: {err}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|err| {
            UpdateError::Install(format!("hash backup {}: {err}", path.display()))
        })?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn validate_version_label(version_label: &str) -> UpdateResult<()> {
    if version_label.is_empty()
        || version_label.len() > 64
        || !version_label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(UpdateError::Install(
            "unsafe update version label refused".into(),
        ));
    }
    Ok(())
}

pub(crate) fn write_binary_atomic_temp(path: &Path, bytes: &[u8]) -> UpdateResult<()> {
    ownmesh_persist::write_atomically_with(path, bytes, |file| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
        }
        #[cfg(not(unix))]
        let _ = file;
        Ok(())
    })
    .map_err(|err| UpdateError::Install(format!("durably stage {}: {err}", path.display())))
}
