//! Delete through handles while denying rename of the checked ancestry.

use super::{
    by_handle_file_info, ensure_handle_under_workspace, for_each_child_windows,
    is_reparse_or_symlink, restricted_relative, retain_workspace_ancestor_chain, MAX_COMPONENTS,
};
use crate::{FsError, FsResult, WorkspaceRoot};
use std::fs::OpenOptions;
use std::io;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ,
    FILE_SHARE_WRITE,
};

fn path_error(path: &Path, source: io::Error) -> FsError {
    if source.kind() == io::ErrorKind::NotFound {
        FsError::NotFound(path.to_path_buf())
    } else {
        FsError::Io {
            path: Some(path.to_path_buf()),
            source,
        }
    }
}

pub(crate) fn delete_enforced(ws: &WorkspaceRoot, rel: &Path, recursive: bool) -> FsResult<()> {
    let rel = restricted_relative(ws, rel)?;
    let parent = rel
        .parent()
        .ok_or_else(|| FsError::InvalidPath("cannot delete the workspace root".into()))?;
    let ancestors = retain_workspace_ancestor_chain(ws, parent)?;
    let root = ancestors
        .first()
        .ok_or_else(|| FsError::InvalidPath("empty workspace ancestry".into()))?;
    let root_info = by_handle_file_info(root).map_err(|err| path_error(ws.root(), err))?;
    remove_child(
        ws,
        &ws.root().join(rel),
        root_info.volume_serial,
        recursive,
        0,
    )
}

fn remove_child(
    ws: &WorkspaceRoot,
    path: &Path,
    volume: u32,
    recursive: bool,
    depth: usize,
) -> FsResult<()> {
    if depth >= MAX_COMPONENTS {
        return Err(FsError::EntryLimit);
    }
    // These handles cannot be renamed/replaced while we descend. Open the leaf
    // reparse point itself, never its target (including for directory links).
    let file = OpenOptions::new()
        .access_mode(DELETE | FILE_GENERIC_READ)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .map_err(|err| path_error(path, err))?;
    let final_path = ensure_handle_under_workspace(&file, ws)?;
    let meta = file.metadata().map_err(|err| path_error(path, err))?;
    let info = by_handle_file_info(&file).map_err(|err| path_error(path, err))?;
    if info.volume_serial != volume {
        return Err(FsError::CrossMount(final_path));
    }
    if !meta.is_dir() && info.number_of_links > 1 {
        return Err(FsError::CrossBoundaryHardlink(final_path));
    }
    if recursive && meta.is_dir() && !is_reparse_or_symlink(&meta) {
        for_each_child_windows(&file, |child| {
            let child_path = final_path.join(&child.name);
            crate::validate_workspace_path(&child_path, true)?;
            remove_child(ws, &child_path, volume, true, depth + 1)
        })?;
    }
    let disposition = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: the live handle was opened with DELETE access. The input is a
    // valid disposition structure and remains live until the syscall returns.
    let removed = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const disposition).cast(),
            u32::try_from(std::mem::size_of_val(&disposition)).unwrap_or_default(),
        )
    };
    if removed == 0 {
        return Err(path_error(path, io::Error::last_os_error()));
    }
    Ok(())
}
