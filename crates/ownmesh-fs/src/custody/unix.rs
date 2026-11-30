//! Restricted Unix operations rooted in a retained workspace descriptor.

use super::unix_at::{self as at, DIR_FLAGS};
use super::{
    final_path_of_handle, hash_open_file, open_dir_nofollow, restricted_relative, HeldDirChild,
    PatchPreimage, MAX_COMPONENTS,
};
use crate::{FileStat, FsError, FsResult, WorkspaceRoot};
use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const READ_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY;

fn path_error(path: &Path, source: io::Error) -> FsError {
    match source.raw_os_error() {
        Some(libc::ENOENT) => FsError::NotFound(path.to_path_buf()),
        Some(libc::ELOOP) => FsError::SymlinkOrReparse(path.to_path_buf()),
        Some(libc::ENOTDIR) => FsError::NotADirectory(path.to_path_buf()),
        Some(libc::EXDEV) => FsError::CrossMount(path.to_path_buf()),
        _ => FsError::Io {
            path: Some(path.to_path_buf()),
            source,
        },
    }
}

fn still_at(file: &File, expected: &Path) -> FsResult<()> {
    let current = final_path_of_handle(file).map_err(|err| path_error(expected, err))?;
    if current == expected {
        Ok(())
    } else {
        Err(FsError::EscapesWorkspace(current))
    }
}

pub(crate) fn retain_root(path: &Path) -> FsResult<Option<Arc<File>>> {
    match open_dir_nofollow(path) {
        Ok(file) => {
            still_at(&file, path)?;
            Ok(Some(Arc::new(file)))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(path_error(path, err)),
    }
}

fn root_dir(ws: &WorkspaceRoot) -> FsResult<Arc<File>> {
    if let Some(root) = &ws.root_dir {
        still_at(root, ws.root())?;
        return Ok(Arc::clone(root));
    }
    retain_root(ws.root())?.ok_or_else(|| FsError::NotFound(ws.root().to_path_buf()))
}

fn open_checked(dir: &File, rel: &Path, path: &Path, flags: libc::c_int) -> FsResult<File> {
    let file = at::open_beneath(dir, rel, flags).map_err(|err| path_error(path, err))?;
    still_at(&file, path)?;
    Ok(file)
}

pub(super) fn open_regular_file(
    ws: &WorkspaceRoot,
    rel: &Path,
    allow_hardlinks: bool,
) -> FsResult<(File, PathBuf)> {
    let rel = restricted_relative(ws, rel)?;
    let path = ws.root().join(&rel);
    let root = root_dir(ws)?;
    let file = open_checked(&root, &rel, &path, READ_FLAGS)?;
    let meta = file.metadata().map_err(|err| path_error(&path, err))?;
    if !meta.is_file() {
        return Err(FsError::NotAFile(path));
    }
    if !allow_hardlinks && meta.nlink() > 1 {
        return Err(FsError::CrossBoundaryHardlink(path));
    }
    Ok((file, path))
}

pub(crate) fn open_dir_enforced(ws: &WorkspaceRoot, rel: &Path) -> FsResult<(File, PathBuf)> {
    let rel = restricted_relative(ws, rel)?;
    let root = root_dir(ws)?;
    if rel.as_os_str().is_empty() {
        let dir = root.try_clone().map_err(|err| path_error(ws.root(), err))?;
        return Ok((dir, ws.root().to_path_buf()));
    }
    let path = ws.root().join(&rel);
    let dir = open_checked(&root, &rel, &path, DIR_FLAGS)?;
    Ok((dir, path))
}

pub(super) fn open_child_dir(dir: &File, name: &Path, path: &Path) -> FsResult<File> {
    open_checked(dir, name, path, DIR_FLAGS)
}

fn same_entry(a: &libc::stat, b: &libc::stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

fn stat_child(dir: &File, leaf: &CStr, path: &Path) -> FsResult<libc::stat> {
    let entry = at::stat_at(dir, leaf).map_err(|err| path_error(path, err))?;
    let dir_meta = at::stat_file(dir).map_err(|err| path_error(path, err))?;
    if entry.st_dev != dir_meta.st_dev {
        return Err(FsError::CrossMount(path.to_path_buf()));
    }
    // An O_PATH open does not access file contents, and O_NOFOLLOW permits
    // statting the final link itself. This also detects same-device bind mounts.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let name = std::ffi::OsStr::from_bytes(leaf.to_bytes());
        let node = at::open_beneath(dir, Path::new(name), libc::O_PATH)
            .map_err(|err| path_error(path, err))?;
        verify_entry(&entry, &node, path)?;
    }
    Ok(entry)
}

fn verify_entry(entry: &libc::stat, file: &File, path: &Path) -> FsResult<()> {
    let meta = at::stat_file(file).map_err(|err| path_error(path, err))?;
    if same_entry(entry, &meta) {
        Ok(())
    } else {
        Err(FsError::SymlinkOrReparse(path.to_path_buf()))
    }
}

fn leaf_of(rel: &Path) -> FsResult<(&Path, &std::ffi::OsStr)> {
    rel.parent()
        .zip(rel.file_name())
        .ok_or_else(|| FsError::InvalidPath("operation requires a child of the workspace".into()))
}

pub(crate) fn stat_enforced(ws: &WorkspaceRoot, rel: &Path, hash: bool) -> FsResult<FileStat> {
    let rel = restricted_relative(ws, rel)?;
    let root = root_dir(ws)?;
    let path = ws.root().join(&rel);
    let mut result = FileStat {
        path: path.to_string_lossy().into_owned(),
        is_dir: true,
        is_file: false,
        is_symlink: false,
        size: 0,
        sha256: None,
    };
    if rel.as_os_str().is_empty() {
        return Ok(result);
    }
    let (parent_rel, leaf) = leaf_of(&rel)?;
    let parent_path = ws.root().join(parent_rel);
    let parent = open_checked(&root, parent_rel, &parent_path, DIR_FLAGS)?;
    let leaf_c = at::name(leaf).map_err(|err| path_error(&path, err))?;
    let entry = stat_child(&parent, &leaf_c, &path)?;
    still_at(&parent, &parent_path)?;
    let kind = entry.st_mode & libc::S_IFMT;
    result.is_dir = kind == libc::S_IFDIR;
    result.is_file = kind == libc::S_IFREG;
    result.is_symlink = kind == libc::S_IFLNK;
    if result.is_dir || result.is_symlink {
        if result.is_symlink {
            result.size = u64::try_from(entry.st_size).unwrap_or_default();
        }
    } else if result.is_file {
        if entry.st_nlink > 1 {
            return Err(FsError::CrossBoundaryHardlink(path));
        }
        result.size = u64::try_from(entry.st_size).unwrap_or_default();
        if hash {
            let mut file = open_checked(&parent, Path::new(leaf), &path, READ_FLAGS)?;
            verify_entry(&entry, &file, &path)?;
            if file
                .metadata()
                .map_err(|err| path_error(&path, err))?
                .nlink()
                > 1
            {
                return Err(FsError::CrossBoundaryHardlink(path));
            }
            result.sha256 = Some(hash_open_file(&mut file, &path)?);
        }
    } else {
        return Err(FsError::NotAFile(path));
    }
    Ok(result)
}

fn ensure_parent(root: &File, root_path: &Path, rel: &Path) -> FsResult<(File, PathBuf)> {
    let path = root_path.join(rel);
    match open_checked(root, rel, &path, DIR_FLAGS) {
        Ok(dir) => return Ok((dir, path)),
        Err(FsError::NotFound(_)) => {}
        Err(err) => return Err(err),
    }
    let mut path = root_path.to_path_buf();
    let mut held = root.try_clone().map_err(|err| path_error(&path, err))?;
    for part in rel {
        let next = path.join(part);
        let child = match open_checked(&held, Path::new(part), &next, DIR_FLAGS) {
            Ok(dir) => dir,
            Err(FsError::NotFound(_)) => {
                let leaf = at::name(part).map_err(|err| path_error(&next, err))?;
                still_at(&held, &path)?;
                match at::mkdir_at(&held, &leaf) {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(path_error(&next, err)),
                }
                open_checked(&held, Path::new(part), &next, DIR_FLAGS)?
            }
            Err(err) => return Err(err),
        };
        path = next;
        held = child;
    }
    Ok((held, path))
}

fn check_write_target(parent: &File, name: &CStr, path: &Path) -> FsResult<libc::stat> {
    let entry = stat_child(parent, name, path)?;
    match entry.st_mode & libc::S_IFMT {
        libc::S_IFLNK => Err(FsError::SymlinkOrReparse(path.to_path_buf())),
        libc::S_IFREG if entry.st_nlink > 1 => {
            Err(FsError::CrossBoundaryHardlink(path.to_path_buf()))
        }
        libc::S_IFREG => Ok(entry),
        _ => Err(FsError::NotAFile(path.to_path_buf())),
    }
}

fn open_patch_target(parent: &File, leaf: &Path, name: &CStr, path: &Path) -> FsResult<File> {
    let entry = check_write_target(parent, name, path)?;
    let file = open_checked(parent, leaf, path, READ_FLAGS)?;
    let live = at::stat_file(&file).map_err(|err| path_error(path, err))?;
    if !same_entry(&entry, &live)
        || live.st_mode & libc::S_IFMT != libc::S_IFREG
        || live.st_nlink > 1
    {
        return Err(PatchPreimage::changed(path));
    }
    Ok(file)
}

pub(super) fn replace_file_enforced<T: AsRef<[u8]>>(
    ws: &WorkspaceRoot,
    rel: &Path,
    check_preimage: bool,
    options: crate::WriteOptions,
    transform: impl FnOnce(Option<&mut File>, &Path) -> FsResult<T>,
) -> FsResult<PathBuf> {
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    let rel = restricted_relative(ws, rel)?;
    let (parent_rel, leaf) = leaf_of(&rel)?;
    let root = root_dir(ws)?;
    let parent_path = ws.root().join(parent_rel);
    let path = parent_path.join(leaf);
    let dest = at::name(leaf).map_err(|err| path_error(&path, err))?;
    let (parent, before, data) = match open_checked(&root, parent_rel, &parent_path, DIR_FLAGS) {
        Ok(parent) => {
            let mut before = if check_preimage {
                PatchPreimage::open(
                    open_patch_target(&parent, Path::new(leaf), &dest, &path),
                    &path,
                )?
            } else {
                match check_write_target(&parent, &dest, &path) {
                    Ok(_) | Err(FsError::NotFound(_)) => {}
                    Err(err) => return Err(err),
                }
                None
            };
            let data = transform(before.as_mut().map(|entry| &mut entry.file), &path)?;
            (parent, before, data)
        }
        Err(FsError::NotFound(_)) => {
            let data = transform(None, &path)?;
            let (parent, _) = ensure_parent(&root, ws.root(), parent_rel)?;
            (parent, None, data)
        }
        Err(err) => return Err(err),
    };
    let temp_name = format!(
        ".ownmesh-{}-{}.tmp",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    );
    let temp_path = parent_path.join(&temp_name);
    let tmp = at::name(temp_name.as_ref()).map_err(|err| path_error(&temp_path, err))?;
    still_at(&parent, &parent_path)?;
    let mut file = at::open_at(&parent, &tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)
        .map_err(|err| path_error(&temp_path, err))?;
    let result = (|| {
        still_at(&file, &temp_path)?;
        file.write_all(data.as_ref())
            .map_err(|err| path_error(&temp_path, err))?;
        if options.durable {
            file.sync_data()
                .map_err(|err| path_error(&temp_path, err))?;
        }
        verify_entry(&stat_child(&parent, &tmp, &temp_path)?, &file, &temp_path)?;
        if check_preimage {
            PatchPreimage::verify(
                before.as_ref(),
                open_patch_target(&parent, Path::new(leaf), &dest, &path),
                &path,
            )?;
        } else {
            match check_write_target(&parent, &dest, &path) {
                Ok(_) | Err(FsError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        still_at(&parent, &parent_path)?;
        if check_preimage && before.is_none() {
            // No-clobber publication for an empty/missing pre-image.
            at::link_at(&parent, &tmp, &dest).map_err(|err| path_error(&path, err))?;
            at::unlink_at(&parent, &tmp, false).map_err(|err| path_error(&temp_path, err))?;
        } else {
            at::rename_at(&parent, &tmp, &dest).map_err(|err| path_error(&path, err))?;
            still_at(&file, &path)?;
        }
        if options.durable {
            parent
                .sync_all()
                .map_err(|err| path_error(&parent_path, err))?;
        }
        Ok(path)
    })();
    if result.is_err() {
        // Clean up only a temp name that still refers to our own file.
        if let Ok(entry) = at::stat_at(&parent, &tmp) {
            if verify_entry(&entry, &file, &temp_path).is_ok() {
                let _ = at::unlink_at(&parent, &tmp, false);
            }
        }
    }
    result
}

pub(crate) fn delete_enforced(ws: &WorkspaceRoot, rel: &Path, recursive: bool) -> FsResult<()> {
    let rel = restricted_relative(ws, rel)?;
    let (parent_rel, leaf) = leaf_of(&rel)?;
    let path = ws.root().join(parent_rel);
    let root = root_dir(ws)?;
    let parent = open_checked(&root, parent_rel, &path, DIR_FLAGS)?;
    remove_child(&parent, &path, Path::new(leaf), recursive, 0)
}

fn remove_child(
    parent: &File,
    parent_path: &Path,
    leaf: &Path,
    recursive: bool,
    depth: usize,
) -> FsResult<()> {
    if depth >= MAX_COMPONENTS {
        return Err(FsError::EntryLimit);
    }
    let path = parent_path.join(leaf);
    let leaf_c = at::name(leaf.as_os_str()).map_err(|err| path_error(&path, err))?;
    let entry = stat_child(parent, &leaf_c, &path)?;
    let kind = entry.st_mode & libc::S_IFMT;
    let is_dir = kind == libc::S_IFDIR;
    if !is_dir && entry.st_nlink > 1 {
        return Err(FsError::CrossBoundaryHardlink(path));
    }
    let held = if is_dir && recursive {
        let dir = open_checked(parent, leaf, &path, DIR_FLAGS)?;
        verify_entry(&entry, &dir, &path)?;
        at::for_each_name(&dir, |name, _| {
            remove_child(&dir, &path, Path::new(&name), true, depth + 1)
        })?;
        Some(dir)
    } else {
        None
    };
    let current = stat_child(parent, &leaf_c, &path)?;
    if current.st_dev != entry.st_dev
        || current.st_ino != entry.st_ino
        || current.st_mode != entry.st_mode
        || current.st_nlink != entry.st_nlink && !is_dir
    {
        return Err(FsError::SymlinkOrReparse(path));
    }
    if let Some(dir) = &held {
        still_at(dir, &path)?;
    }
    still_at(parent, parent_path)?;
    // unlinkat has no compare-inode flag. A late name replacement cannot
    // redirect traversal: it can remove only a single entry of the selected type.
    at::unlink_at(parent, &leaf_c, is_dir).map_err(|err| path_error(&path, err))
}

pub(super) fn for_each_child(
    dir: &File,
    path: &Path,
    mut visit: impl FnMut(HeldDirChild) -> FsResult<()>,
) -> FsResult<()> {
    still_at(dir, path)?;
    at::for_each_name(dir, |name, kind| {
        let (is_dir, is_symlink, size) = match kind {
            libc::DT_REG | libc::DT_UNKNOWN => {
                let leaf = at::name(&name).map_err(|err| path_error(path, err))?;
                let entry =
                    at::stat_at(dir, &leaf).map_err(|err| path_error(&path.join(&name), err))?;
                let kind = entry.st_mode & libc::S_IFMT;
                (
                    kind == libc::S_IFDIR,
                    kind == libc::S_IFLNK,
                    (kind == libc::S_IFREG)
                        .then(|| u64::try_from(entry.st_size).unwrap_or_default()),
                )
            }
            kind => (kind == libc::DT_DIR, kind == libc::DT_LNK, None),
        };
        visit(HeldDirChild {
            name,
            is_dir,
            is_symlink,
            size,
        })
    })?;
    still_at(dir, path)
}
