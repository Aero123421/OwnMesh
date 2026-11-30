use ownmesh_broker_client::BrokerRequestV2;
use ownmesh_domain::MAX_STRUCTURED_EXECUTABLE_BYTES;
use ownmesh_exec::{classify_command_kind_in_dir, CommandKind};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub(super) struct StagedExecutable(pub(super) PathBuf);

impl Drop for StagedExecutable {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn prepare_staging_dir(path: &Path) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(format!(
                "create broker staging directory {}: {error}",
                path.display()
            ))
        }
    }
    let md = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !md.is_dir() || md.uid() != 0 || md.mode() & 0o077 != 0 {
        return Err(
            "broker staging directory must be root-owned private non-symlink (fail-closed)".into(),
        );
    }
    Ok(())
}

pub(super) fn stage_executable(
    request: &BrokerRequestV2,
    staging_dir: &Path,
) -> Result<StagedExecutable, String> {
    let facts = &request.facts;
    if facts.canonical_cwd.is_some() {
        return Err("non-None cwd is unsupported for privileged broker execution; safe pinned cwd handoff is not implemented".into());
    }
    let source = Path::new(&facts.executable.canonical_path);
    let mut input = open_pinned_source(source)?;
    // This must use the original, custody-checked names. In particular, the
    // private exec-<uuid> name hides shell and interpreter basenames.
    classify_source(&facts.executable.canonical_path, &facts.argv)?;
    let before = input.metadata().map_err(|e| e.to_string())?;
    if before.len() != facts.executable.image_len || before.len() > MAX_STRUCTURED_EXECUTABLE_BYTES
    {
        return Err("source executable bounded length changed (fail-closed)".into());
    }
    let stage = staging_dir.join(format!("exec-{}", uuid::Uuid::new_v4().simple()));
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o500)
        .open(&stage)
        .map_err(|e| format!("create private staged executable: {e}"))?;
    let staged = StagedExecutable(stage);
    let mut hash = Sha256::new();
    let mut total = 0_u64;
    let mut buf = [0_u8; 8192];
    loop {
        let n = input.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_STRUCTURED_EXECUTABLE_BYTES {
            return Err("source executable exceeds staging bound".into());
        }
        hash.update(&buf[..n]);
        output.write_all(&buf[..n]).map_err(|e| e.to_string())?;
    }
    let after = input.metadata().map_err(|e| e.to_string())?;
    if after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.len() != before.len()
        || total != facts.executable.image_len
        || hex::encode(hash.finalize()) != facts.executable.image_sha256
    {
        return Err("pinned source executable identity/hash mismatch (fail-closed)".into());
    }
    output
        .set_permissions(fs::Permissions::from_mode(0o500))
        .map_err(|e| e.to_string())?;
    output.sync_all().map_err(|e| e.to_string())?;
    let md = output.metadata().map_err(|e| e.to_string())?;
    if !md.is_file() || md.uid() != 0 || md.mode() & 0o777 != 0o500 || md.len() != total {
        return Err("staged executable lost root-only immutable custody".into());
    }
    Ok(staged)
}

fn classify_source(canonical_path: &str, argv: &[String]) -> Result<(), String> {
    let Some((program, arguments)) = argv.split_first() else {
        return Err("broker executable argv is empty (fail-closed)".into());
    };
    if [canonical_path, program].into_iter().any(|name| {
        classify_command_kind_in_dir(CommandKind::Structured, name, arguments, None)
            != CommandKind::Structured
    }) {
        return Err("shell-classified executable is forbidden in broker v2".into());
    }
    Ok(())
}

/// Walk from a trusted root using retained parent descriptors. Validate custody
/// before descending so an unprivileged user cannot swap a checked component.
fn open_pinned_source(path: &Path) -> Result<File, String> {
    use rustix::fs::{openat, Mode, OFlags};

    if !path.is_absolute() {
        return Err("source executable must be absolute (fail-closed)".into());
    }
    let mut current_path = PathBuf::from("/");
    let mut parent = File::open(&current_path).map_err(|e| e.to_string())?;
    verify_source_node(&parent, &current_path, true)?;
    let mut components = path.components().skip(1).peekable();
    while let Some(Component::Normal(name)) = components.next() {
        let directory = components.peek().is_some();
        let mut flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        if directory {
            flags |= OFlags::DIRECTORY;
        }
        current_path.push(name);
        if !directory && current_path.as_os_str() != path.as_os_str() {
            return Err("source executable path is not canonical (fail-closed)".into());
        }
        let file = File::from(openat(&parent, name, flags, Mode::empty()).map_err(|e| {
            format!(
                "open pinned executable component {}: {e}",
                current_path.display()
            )
        })?);
        verify_source_node(&file, &current_path, directory)?;
        if !directory {
            return Ok(file);
        }
        parent = file;
    }
    Err("source executable must have normal path components (fail-closed)".into())
}

fn verify_source_node(file: &File, path: &Path, directory: bool) -> Result<(), String> {
    let md = file.metadata().map_err(|e| e.to_string())?;
    if md.uid() != 0
        || md.mode() & 0o022 != 0
        || !(if directory { md.is_dir() } else { md.is_file() })
    {
        return Err(format!(
            "source executable component {} must be root-owned, not group/other writable, and the expected type (fail-closed)",
            path.display()
        ));
    }
    // Linux POSIX ACL writes are constrained by the group mode mask; macOS
    // extended ACL permissions can grant access independently of the mode.
    #[cfg(target_os = "macos")]
    crate::macos_lifecycle::ensure_no_acl(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_original_executable_and_argv_before_staging() {
        for (source, argv0) in [
            ("/bin/sh", "/bin/sh"),
            ("/usr/bin/python3", "/bin/echo"),
            ("/bin/echo", "python3"),
        ] {
            assert!(classify_source(source, &[argv0.to_owned()])
                .unwrap_err()
                .contains("shell-classified"));
        }
    }

    #[test]
    fn rejects_untrusted_ancestry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("program");
        fs::write(&path, b"not an executable").unwrap();
        assert!(open_pinned_source(&path).is_err());
    }
}
