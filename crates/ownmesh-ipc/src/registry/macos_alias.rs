use crate::IpcResult;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Accept only the fixed root-controlled aliases shipped by macOS.
pub(super) fn is_trusted_macos_alias(path: &Path) -> IpcResult<bool> {
    let relative = match path.to_str() {
        Some("/var") => "private/var",
        Some("/tmp") => "private/tmp",
        _ => return Ok(false),
    };
    let absolute = Path::new("/").join(relative);
    let metadata = fs::symlink_metadata(path)?;
    let link_target = fs::read_link(path)?;
    if metadata.uid() != 0
        || (link_target != Path::new(relative) && link_target != absolute)
        || fs::canonicalize(path)? != absolute
    {
        return Ok(false);
    }
    for directory in [Path::new("/private"), absolute.as_path()] {
        let metadata = fs::symlink_metadata(directory)?;
        // /private/tmp is intentionally world-writable but sticky. The caller
        // still checks custody of descendants under the ordinary sticky rules.
        let trusted_mode = if directory == Path::new("/private/tmp") {
            metadata.mode() & 0o1000 != 0
        } else {
            metadata.mode() & 0o022 == 0
        };
        if !metadata.is_dir() || metadata.uid() != 0 || !trusted_mode {
            return Ok(false);
        }
    }
    Ok(true)
}
