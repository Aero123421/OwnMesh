use super::*;

pub(super) fn finish_custody(
    invocation_path: &Path,
    invocation_pin: &ExecutablePin,
    backing_pin: &ExecutablePin,
    shebang_pin: Option<&ShebangInterpreterPin>,
    mut invocation: File,
    mut backing: File,
    staging_root: &Path,
) -> ExecResult<PreparedImage> {
    if let Some(ancestors) = macos_restricted_path_custody(
        invocation_path,
        invocation_pin,
        backing_pin,
        &mut invocation,
        &mut backing,
    )? {
        if shebang_pin.is_some() || super::super::file_has_shebang(&mut backing)? {
            return Err(ExecError::Journal(
                "restricted macOS launch requires a native executable".into(),
            ));
        }
        return Ok(PreparedImage::RestrictedPath(MacOsRestrictedPathCustody {
            launcher_path: PathBuf::from(&backing_pin.path),
            _invocation: invocation,
            _backing: backing,
            _ancestors: ancestors,
        }));
    }

    let mut snapshot =
        stage_verified_image(&mut invocation, invocation_path, backing_pin, staging_root)?;
    // Inspect the verified copy, never the mutable source of the snapshot.
    if super::super::file_has_shebang(&mut snapshot.image)? {
        if invocation_pin.policy_kind == super::super::CommandKind::Structured.as_str() {
            return Err(ExecError::Journal(
                "structured executable cannot launch a shebang script".into(),
            ));
        }
        let pin = validate_shebang_pin(&mut snapshot.image, backing_pin, shebang_pin)?;
        let interpreter = prepare_executable(
            Path::new(&pin.invocation.path),
            &pin.invocation,
            &pin.backing,
            Some(staging_root),
        )?;
        return Ok(PreparedImage::MacOsScript {
            script: snapshot,
            interpreter: Box::new(interpreter),
            interpreter_args: pin.args.clone(),
        });
    }
    if shebang_pin.is_some() {
        return Err(ExecError::Journal(
            "approved shebang contract no longer matches a native executable".into(),
        ));
    }
    Ok(PreparedImage::Snapshot(snapshot))
}

fn macos_restricted_path_custody(
    invocation_path: &Path,
    invocation_pin: &ExecutablePin,
    backing_pin: &ExecutablePin,
    invocation: &mut File,
    backing: &mut File,
) -> ExecResult<Option<Vec<File>>> {
    use std::os::macos::fs::MetadataExt as MacOsMetadataExt;
    use std::os::unix::fs::MetadataExt as UnixMetadataExt;

    // SF_RESTRICTED is the Darwin system-immutable flag from <sys/stat.h>.
    // Ordinary user-owned executables stay on the independent snapshot path.
    const SF_RESTRICTED: u32 = 0x0008_0000;
    let metadata = backing.metadata()?;
    if MacOsMetadataExt::st_flags(&metadata) & SF_RESTRICTED == 0 {
        return Ok(None);
    }
    if !metadata.is_file()
        || UnixMetadataExt::uid(&metadata) != 0
        || UnixMetadataExt::mode(&metadata) & 0o022 != 0
    {
        return Err(ExecError::Journal(
            "restricted macOS executable lacks root-owned immutable custody".into(),
        ));
    }

    let backing_path = Path::new(&backing_pin.path);
    if std::fs::canonicalize(backing_path)? != backing_path {
        return Err(ExecError::Journal(
            "restricted macOS executable backing path is not canonical".into(),
        ));
    }
    require_macos_path_not_writable(backing_path)?;

    let mut ancestor_paths: Vec<&Path> = backing_path.ancestors().skip(1).collect();
    ancestor_paths.reverse();
    let mut ancestors = Vec::with_capacity(ancestor_paths.len());
    for directory in ancestor_paths {
        let path_metadata = std::fs::symlink_metadata(directory)?;
        if !path_metadata.is_dir()
            || path_metadata.file_type().is_symlink()
            || UnixMetadataExt::uid(&path_metadata) != 0
            || UnixMetadataExt::mode(&path_metadata) & 0o022 != 0
        {
            return Err(ExecError::Journal(format!(
                "restricted macOS executable ancestor lacks root-owned immutable custody: {}",
                directory.display()
            )));
        }
        require_macos_path_not_writable(directory)?;
        let handle = open_macos_directory_custody(directory)?;
        let opened_metadata = handle.metadata()?;
        if UnixMetadataExt::dev(&opened_metadata) != UnixMetadataExt::dev(&path_metadata)
            || UnixMetadataExt::ino(&opened_metadata) != UnixMetadataExt::ino(&path_metadata)
        {
            return Err(ExecError::Journal(format!(
                "restricted macOS executable ancestor changed while opening: {}",
                directory.display()
            )));
        }
        ancestors.push(handle);
    }

    // Revalidate after the full ancestor inspection. From this point the
    // unprivileged daemon cannot replace the SF_RESTRICTED image or any path
    // component used by posix_spawn.
    verify_path_entry_pin(invocation_path, invocation_pin)?;
    verify_open_file_pin(invocation, invocation_path, invocation_pin)?;
    verify_open_file_pin(invocation, invocation_path, backing_pin)?;
    verify_path_entry_pin(backing_path, backing_pin)?;
    verify_open_file_pin(backing, backing_path, backing_pin)?;
    if open_file_identity(invocation)? != open_file_identity(backing)? {
        return Err(ExecError::Journal(
            "restricted macOS invocation changed during custody validation".into(),
        ));
    }

    Ok(Some(ancestors))
}

fn require_macos_path_not_writable(path: &Path) -> ExecResult<()> {
    use rustix::fs::Access;
    match rustix::fs::access(path, Access::WRITE_OK) {
        Ok(()) => Err(ExecError::Journal(format!(
            "restricted macOS executable custody path is writable by the daemon: {}",
            path.display()
        ))),
        Err(error)
            if error == rustix::io::Errno::ACCESS
                || error == rustix::io::Errno::PERM
                || error == rustix::io::Errno::ROFS =>
        {
            Ok(())
        }
        Err(error) => Err(ExecError::Io(error.into())),
    }
}

fn open_macos_directory_custody(path: &Path) -> ExecResult<File> {
    use rustix::fs::{open, Mode, OFlags};
    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY,
        Mode::empty(),
    )
    .map_err(|error| ExecError::Io(error.into()))?;
    Ok(File::from(descriptor))
}
