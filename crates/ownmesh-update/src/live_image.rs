//! Replacing a running executable on Windows (#416 P1).
//!
//! Windows refuses to overwrite or delete a mapped `.exe` image, but it does
//! allow renaming it inside the same directory. Self-update therefore parks
//! the live image as `<name>.old.<pid>`, places the new binary at the original
//! path, and moves the parked image back if placement fails. A parked image
//! that is still running cannot be deleted; the next update removes it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

fn parked_path(final_path: &Path, pid: u32) -> PathBuf {
    let mut name = final_path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".old.{pid}"));
    final_path.with_file_name(name)
}

/// Best-effort removal of images parked by earlier updates.
fn remove_stale_parked(final_path: &Path) {
    let (Some(dir), Some(name)) = (final_path.parent(), final_path.file_name()) else {
        return;
    };
    let mut prefix = name.to_os_string();
    prefix.push(".old.");
    let prefix = prefix.to_string_lossy().into_owned();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Park the image at `final_path` (if any), run `place`, and restore the
/// parked image when `place` fails.
pub(crate) fn replace_parking_live_image(
    final_path: &Path,
    place: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    remove_stale_parked(final_path);
    let parked = parked_path(final_path, std::process::id());
    let moved = match fs::rename(final_path, &parked) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error),
    };
    if let Err(error) = place() {
        if moved {
            fs::rename(&parked, final_path).map_err(|restore| {
                io::Error::other(format!(
                    "{error}; restoring {} failed: {restore}",
                    final_path.display()
                ))
            })?;
        }
        return Err(error);
    }
    if moved {
        let _ = fs::remove_file(&parked);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_success_replaces_and_parks_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("ownmesh.exe");
        fs::write(&exe, b"old").unwrap();
        fs::write(parked_path(&exe, 1), b"stale").unwrap();
        replace_parking_live_image(&exe, || fs::write(&exe, b"new")).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "stale and current parked images removed");
    }

    #[test]
    fn placement_failure_restores_the_live_image() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("ownmeshd.exe");
        fs::write(&exe, b"old").unwrap();
        let error = replace_parking_live_image(&exe, || {
            assert!(!exe.exists(), "live image is parked before placement");
            Err(io::Error::other("copy failed"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "copy failed");
        assert_eq!(fs::read(&exe).unwrap(), b"old");
        assert!(!parked_path(&exe, std::process::id()).exists());
    }

    #[test]
    fn first_install_has_nothing_to_park() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("ownmesh.exe");
        replace_parking_live_image(&exe, || fs::write(&exe, b"new")).unwrap();
        assert_eq!(fs::read(&exe).unwrap(), b"new");
    }
}
