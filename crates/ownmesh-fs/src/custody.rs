//! Handle-rooted workspace custody for restricted modes.
//!
//! Restricted (`enforce=true`) filesystem side effects must not trust a path
//! string across a TOCTOU gap. Operations open the target (or its parent),
//! revalidate the opened handle's final path against the workspace root, and
//! only then read, write, hash, or delete. Symlink / junction / reparse points
//! are never followed as an authority boundary in restricted mode: a racing
//! replacement that leaves the handle outside the root fails closed before any
//! content is returned or committed.

#![allow(
    clippy::doc_markdown,
    clippy::items_after_statements,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::too_many_lines
)]

use crate::{strip_workspace_root, validate_workspace_path, FsError, FsResult, WorkspaceRoot};
use std::fs::{self, File, OpenOptions};
#[cfg(windows)]
use std::io::Write;
use std::io::{Read, Seek, SeekFrom};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
mod unix_at;
#[cfg(windows)]
mod windows_delete;
#[cfg(windows)]
mod windows_rename;

use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
pub(crate) use unix::{delete_enforced, open_dir_enforced, retain_root, stat_enforced};
#[cfg(windows)]
pub(crate) use windows_delete::delete_enforced;

/// Maximum components accepted for a single relative workspace path.
const MAX_COMPONENTS: usize = 128;

/// Normalize a caller path into workspace-relative normal components.
///
/// Rejects absolute paths, prefixes, and `..` that would climb above the root
/// of the relative walk (the workspace root is applied by the caller).
pub(crate) fn relative_components(rel: &Path) -> FsResult<Vec<std::ffi::OsString>> {
    if rel.as_os_str().is_empty() {
        return Ok(Vec::new());
    }
    validate_workspace_path(rel, true)?;
    if rel.is_absolute() {
        return Err(FsError::InvalidPath(format!(
            "absolute path not permitted in restricted custody walk: {}",
            rel.display()
        )));
    }

    let mut out: Vec<std::ffi::OsString> = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(s) => {
                if s.is_empty() {
                    return Err(FsError::InvalidPath(rel.display().to_string()));
                }
                out.push(s.to_os_string());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if out.pop().is_none() {
                    return Err(FsError::EscapesWorkspace(rel.to_path_buf()));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(FsError::InvalidPath(rel.display().to_string()));
            }
        }
        if out.len() > MAX_COMPONENTS {
            return Err(FsError::InvalidPath(rel.display().to_string()));
        }
    }
    Ok(out)
}

fn restricted_relative(ws: &WorkspaceRoot, path: &Path) -> FsResult<PathBuf> {
    let rel = if path.is_absolute() {
        strip_workspace_root(path, ws.root())
            .ok_or_else(|| FsError::EscapesWorkspace(path.to_path_buf()))?
    } else {
        path
    };
    Ok(relative_components(rel)?.into_iter().collect())
}

/// Final path of an open handle (platform-native). Used to revalidate custody
/// after open and before any side effect or content return.
pub(crate) fn final_path_of_handle(file: &File) -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        final_path_windows(file)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let link = format!("/proc/self/fd/{fd}");
        fs::read_link(link)
    }
    #[cfg(target_vendor = "apple")]
    {
        final_path_unix_fcntl(file)
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_vendor = "apple"))))]
    {
        let _ = file;
        Err(std::io::ErrorKind::Unsupported.into())
    }
}

#[cfg(windows)]
fn final_path_windows(file: &File) -> std::io::Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, VOLUME_NAME_DOS,
    };

    let handle = file.as_raw_handle();
    // First probe for required size.
    let needed = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            std::ptr::null_mut(),
            0,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if needed == 0 {
        return Err(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() }.cast_signed(),
        ));
    }
    let mut buf = vec![0u16; needed as usize + 2];
    let buf_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
    let written = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf_len,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    };
    if written == 0 || (written as usize) >= buf.len() {
        return Err(std::io::Error::from_raw_os_error(
            unsafe { GetLastError() }.cast_signed(),
        ));
    }
    buf.truncate(written as usize);
    let os = std::ffi::OsString::from_wide(&buf);
    Ok(crate::windows_path::strip_extended_prefix(PathBuf::from(
        os,
    )))
}

#[cfg(target_vendor = "apple")]
fn final_path_unix_fcntl(file: &File) -> std::io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    let mut buf = [0_u8; libc::PATH_MAX as usize];
    // SAFETY: F_GETPATH writes a NUL-terminated path into a PATH_MAX buffer.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buf.as_mut_ptr()) };
    if rc == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let path = std::ffi::CStr::from_bytes_until_nul(&buf).map_err(std::io::Error::other)?;
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(path.to_bytes())))
}

#[cfg(any(windows, all(test, target_os = "linux")))]
fn ensure_handle_under_workspace(file: &File, ws: &WorkspaceRoot) -> FsResult<PathBuf> {
    let final_path = final_path_of_handle(file).map_err(|source| FsError::Io {
        path: Some(ws.root().to_path_buf()),
        source,
    })?;
    if strip_workspace_root(&final_path, ws.root()).is_none() {
        return Err(FsError::EscapesWorkspace(final_path));
    }
    Ok(final_path)
}

pub(crate) fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn open_existing_nofollow(path: &Path, read: bool, write: bool) -> std::io::Result<File> {
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let mut opts = OpenOptions::new();
        opts.read(read).write(write);
        // Open the reparse point itself so a racing symlink/junction is visible
        // on the handle and rejected before content I/O.
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        opts.open(path)
    }
}

#[cfg(unix)]
const fn libc_o_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

fn open_dir_nofollow(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow() | libc::O_DIRECTORY)
            .open(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }
}

/// Open a directory while deliberately withholding `FILE_SHARE_DELETE`.
///
/// A handle-relative Windows `FileLinkInformation` publish pins only the final
/// parent directory.  Holding this mode for the whole workspace-root to parent
/// chain also prevents an attacker from renaming any ancestor out of the
/// workspace and replacing it with a junction between validation and commit.
#[cfg(windows)]
fn open_dir_nofollow_no_delete_share(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    OpenOptions::new()
        .read(true)
        // Do not permit DELETE sharing: every retained ancestor is thereby
        // non-rehomeable until `NtSetInformationFile` has completed.
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Retain delete-denying handles for the exact workspace ancestry that owns a
/// destination parent.  This is Windows-only because it closes a Windows
/// namespace rehoming primitive; other restricted platforms fail closed for
/// handle-relative publication below.
#[cfg(windows)]
fn retain_workspace_ancestor_chain(ws: &WorkspaceRoot, parent_rel: &Path) -> FsResult<Vec<File>> {
    let root = ws.root().to_path_buf();
    let mut path = root.clone();
    let mut retained = Vec::new();
    let root_handle = open_dir_nofollow_no_delete_share(&path).map_err(|source| FsError::Io {
        path: Some(path.clone()),
        source,
    })?;
    ensure_not_reparse_handle(&root_handle, &path)?;
    let root_final = ensure_handle_under_workspace(&root_handle, ws)?;
    if !strip_workspace_root(&root_final, ws.root()).is_some_and(|p| p.as_os_str().is_empty()) {
        return Err(FsError::EscapesWorkspace(root_final));
    }
    if !root_handle
        .metadata()
        .map_err(|source| FsError::Io {
            path: Some(root_final.clone()),
            source,
        })?
        .is_dir()
    {
        return Err(FsError::NotADirectory(root_final));
    }
    retained.push(root_handle);
    path = root;

    for component in relative_components(parent_rel)? {
        path.push(component);
        let handle = open_dir_nofollow_no_delete_share(&path).map_err(|source| FsError::Io {
            path: Some(path.clone()),
            source,
        })?;
        ensure_not_reparse_handle(&handle, &path)?;
        let final_path = ensure_handle_under_workspace(&handle, ws)?;
        if !handle
            .metadata()
            .map_err(|source| FsError::Io {
                path: Some(final_path.clone()),
                source,
            })?
            .is_dir()
        {
            return Err(FsError::NotADirectory(final_path));
        }
        retained.push(handle);
    }
    Ok(retained)
}

/// Build a restricted path by walking normal components without following
/// symlink authority. Each intermediate must be a real directory (not a
/// reparse/symlink). The returned path is the joined lexical path under root;
/// callers must still open + revalidate the handle final path.
#[cfg(windows)]
fn join_enforced_path(ws: &WorkspaceRoot, rel: &Path) -> FsResult<PathBuf> {
    let comps = relative_components(&restricted_relative(ws, rel)?)?;
    let root = ws.root().to_path_buf();
    // Pin the workspace root directory handle for the walk.
    let root_handle = open_dir_nofollow(&root).map_err(|source| FsError::Io {
        path: Some(root.clone()),
        source,
    })?;
    let root_final = ensure_handle_under_workspace(&root_handle, ws)?;
    drop(root_handle);

    let mut cur = root_final;
    for (idx, comp) in comps.iter().enumerate() {
        let next = cur.join(comp);
        let is_last = idx + 1 == comps.len();
        // Prefer symlink_metadata so we observe reparse points before open.
        match fs::symlink_metadata(&next) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(FsError::SymlinkOrReparse(next));
                }
                if !is_last && !meta.is_dir() {
                    return Err(FsError::NotADirectory(next));
                }
                // Pin intermediate directories so a replacement is harder and so
                // we revalidate identity before descending.
                if is_last {
                    cur = next;
                } else {
                    let dir = open_dir_nofollow(&next).map_err(|source| FsError::Io {
                        path: Some(next.clone()),
                        source,
                    })?;
                    let dir_meta = dir.metadata().map_err(|source| FsError::Io {
                        path: Some(next.clone()),
                        source,
                    })?;
                    if is_reparse_or_symlink(&dir_meta) || !dir_meta.is_dir() {
                        return Err(FsError::SymlinkOrReparse(next));
                    }
                    let pinned = ensure_handle_under_workspace(&dir, ws)?;
                    drop(dir);
                    cur = pinned;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Missing final/intermediate: keep the lexical join under the
                // pinned root. create_dir_all + parent handle revalidation run
                // at write time before any side effect.
                cur = next;
            }
            Err(source) => {
                return Err(FsError::Io {
                    path: Some(next),
                    source,
                });
            }
        }
    }
    Ok(cur)
}

#[cfg(windows)]
fn ensure_not_reparse_handle(file: &File, path: &Path) -> FsResult<()> {
    let meta = file.metadata().map_err(|source| FsError::Io {
        path: Some(path.to_path_buf()),
        source,
    })?;
    if is_reparse_or_symlink(&meta) {
        return Err(FsError::SymlinkOrReparse(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(windows)]
fn ensure_no_cross_boundary_alias(file: &File, path: &Path, ws: &WorkspaceRoot) -> FsResult<()> {
    let info = ensure_same_mount(file, path, ws)?;
    if info.number_of_links > 1 {
        return Err(FsError::CrossBoundaryHardlink(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
struct ByHandleInfo {
    volume_serial: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

#[cfg(windows)]
fn by_handle_file_info(file: &File) -> std::io::Result<ByHandleInfo> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
    let ok = unsafe {
        GetFileInformationByHandle(
            file.as_raw_handle() as HANDLE,
            std::ptr::from_mut(&mut info),
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(ByHandleInfo {
        volume_serial: info.dwVolumeSerialNumber,
        number_of_links: info.nNumberOfLinks,
        file_index_high: info.nFileIndexHigh,
        file_index_low: info.nFileIndexLow,
    })
}

#[cfg(windows)]
fn volume_serial_of_handle(file: &File) -> std::io::Result<u32> {
    Ok(by_handle_file_info(file)?.volume_serial)
}

/// Open an existing regular file under the workspace for reading.
pub(crate) fn open_regular_file_read(ws: &WorkspaceRoot, rel: &Path) -> FsResult<(File, PathBuf)> {
    open_regular_file_read_with_alias_policy(ws, rel, false)
}

/// Publish a retained source file into a verified workspace parent without
/// replacing an existing child.
///
/// Restricted publication is currently supported only on Windows, where every
/// workspace ancestor is retained without delete sharing and the native link
/// operation is rooted at the held parent handle. Linux/macOS do not expose the
/// equivalent complete ancestry custody primitive to this implementation, so
/// restricted publication fails closed rather than using a capability-dependent
/// `linkat` path. Full-access workspaces remain explicitly unrestricted.
pub(crate) fn publish_retained_file_no_replace(
    ws: &WorkspaceRoot,
    rel: &Path,
    source: &File,
) -> FsResult<()> {
    let components = relative_components(rel)?;
    let (leaf, parents) = components
        .split_last()
        .ok_or_else(|| FsError::InvalidPath("empty transfer destination".into()))?;
    let mut parent_rel = PathBuf::new();
    for component in parents {
        parent_rel.push(component);
    }
    #[cfg(windows)]
    {
        // Keep this vector alive through the NT call.  In particular, the root
        // and every intermediate parent deny DELETE sharing, so no validated
        // ancestor can be rehomed and replaced by a junction before commit.
        let ancestors = retain_workspace_ancestor_chain(ws, &parent_rel)?;
        let parent = ancestors
            .last()
            .ok_or_else(|| FsError::InvalidPath("empty workspace ancestry".into()))?;
        let parent_final = ensure_handle_under_workspace(parent, ws)?;
        publish_retained_file_to_parent(parent, &parent_final, leaf, source, false)
    }
    #[cfg(not(windows))]
    {
        let _ = (ws, parent_rel, leaf, source);
        Err(FsError::InvalidPath(
            "restricted retained transfer publish is unsupported on this platform".into(),
        ))
    }
}

pub(crate) fn publish_retained_file_replace_if_hash(
    ws: &WorkspaceRoot,
    rel: &Path,
    source: &File,
    expected_sha256: &str,
    new_sha256: &str,
) -> FsResult<()> {
    let (mut dest, dest_path) = open_regular_file_read(ws, rel)?;
    let actual = hash_open_file(&mut dest, &dest_path)?;
    drop(dest);
    if actual == new_sha256 {
        return Ok(());
    }
    if actual != expected_sha256 {
        return Err(FsError::HashMismatch {
            path: dest_path,
            expected: expected_sha256.to_string(),
            actual,
        });
    }
    let (mut dest_again, dest_path_again) = open_regular_file_read(ws, rel)?;
    let actual_again = hash_open_file(&mut dest_again, &dest_path_again)?;
    drop(dest_again);
    if actual_again != expected_sha256 {
        return Err(FsError::HashMismatch {
            path: dest_path_again,
            expected: expected_sha256.to_string(),
            actual: actual_again,
        });
    }
    let components = relative_components(rel)?;
    let (leaf, parents) = components
        .split_last()
        .ok_or_else(|| FsError::InvalidPath("empty transfer destination".into()))?;
    let mut parent_rel = PathBuf::new();
    for component in parents {
        parent_rel.push(component);
    }
    #[cfg(windows)]
    {
        let ancestors = retain_workspace_ancestor_chain(ws, &parent_rel)?;
        let parent = ancestors
            .last()
            .ok_or_else(|| FsError::InvalidPath("empty workspace ancestry".into()))?;
        let parent_final = ensure_handle_under_workspace(parent, ws)?;
        publish_retained_file_to_parent(parent, &parent_final, leaf, source, true)
    }
    #[cfg(not(windows))]
    {
        let _ = (ws, parent_rel, leaf, source);
        Err(FsError::InvalidPath(
            "restricted retained transfer publish is unsupported on this platform".into(),
        ))
    }
}

/// Commit through an already-attested parent directory handle. Kept separate
/// from path admission so adversarial tests can rename the lexical parent
/// after the handle is retained and prove the side effect remains pinned.
#[cfg(any(windows, all(test, target_os = "linux")))]
fn publish_retained_file_to_parent(
    parent: &File,
    parent_final: &Path,
    leaf: &std::ffi::OsString,
    source: &File,
    replace_if_exists: bool,
) -> FsResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Wdk::Storage::FileSystem::{FileLinkInformation, NtSetInformationFile};
        use windows_sys::Win32::Foundation::{RtlNtStatusToDosError, HANDLE};
        use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

        // FILE_LINK_INFORMATION is deliberately represented locally: the WDK
        // binding exposes `NtSetInformationFile(FileLinkInformation)` but not
        // the variable-length buffer. `SetFileInformationByHandle` cannot be
        // used here: its class 11 is `FileIdBothDirectoryRestartInfo`, not the
        // NT `FileLinkInformation` class. RootDirectory keeps the side effect
        // pinned to this retained parent; ReplaceIfExists=FALSE preserves
        // no-replace semantics after a rename/junction swap.
        let name: Vec<u16> = leaf.as_os_str().encode_wide().collect();
        if name.is_empty() {
            return Err(FsError::InvalidPath("empty transfer destination".into()));
        }
        let (mut buffer, total) = file_link_information_buffer(
            parent.as_raw_handle() as HANDLE,
            &name,
            replace_if_exists,
        )?;
        unsafe {
            let mut io_status: IO_STATUS_BLOCK = std::mem::zeroed();
            let status = NtSetInformationFile(
                source.as_raw_handle() as HANDLE,
                &raw mut io_status,
                buffer.as_mut_ptr().cast(),
                total,
                FileLinkInformation,
            );
            if status < 0 {
                return Err(FsError::Io {
                    path: Some(parent_final.join(leaf)),
                    source: std::io::Error::from_raw_os_error(
                        i32::try_from(RtlNtStatusToDosError(status)).unwrap_or(i32::MAX),
                    ),
                });
            }
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (parent, parent_final, leaf, source, replace_if_exists);
        Err(FsError::InvalidPath(
            "restricted handle-relative transfer publish is unsupported on this platform".into(),
        ))
    }
}

/// Native `FILE_LINK_INFORMATION` ABI.  The trailing `WCHAR[1]` is real: on
/// 32-bit Windows, omitting it makes the one-character filename write extend
/// beyond a header-only allocation.
#[cfg(windows)]
#[repr(C)]
struct FileLinkInformation {
    replace_if_exists: u8,
    root_directory: windows_sys::Win32::Foundation::HANDLE,
    file_name_length: u32,
    file_name: [u16; 1],
}

#[cfg(windows)]
fn file_link_information_buffer(
    root_directory: windows_sys::Win32::Foundation::HANDLE,
    name: &[u16],
    replace_if_exists: bool,
) -> FsResult<(Vec<u8>, u32)> {
    let name_bytes = name
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| FsError::InvalidPath("transfer destination too long".into()))?;
    if name_bytes == 0 {
        return Err(FsError::InvalidPath("empty transfer destination".into()));
    }
    let file_name_offset = std::mem::offset_of!(FileLinkInformation, file_name);
    let total = file_name_offset
        .checked_add(name_bytes)
        .ok_or_else(|| FsError::InvalidPath("transfer destination too long".into()))?;
    let total_u32 = u32::try_from(total)
        .map_err(|_| FsError::InvalidPath("transfer destination too long".into()))?;
    let mut buffer = vec![0_u8; total];
    unsafe {
        // `total` intentionally excludes C ABI tail padding. Do not write a
        // whole Rust struct here: on i686 a one-character name is 14 bytes
        // while `size_of::<FileLinkInformation>()` is 16. The byte vector also
        // has only u8 alignment, so every multi-byte field is unaligned.
        *buffer
            .as_mut_ptr()
            .add(std::mem::offset_of!(FileLinkInformation, replace_if_exists)) =
            u8::from(replace_if_exists);
        std::ptr::write_unaligned(
            buffer
                .as_mut_ptr()
                .add(std::mem::offset_of!(FileLinkInformation, root_directory))
                .cast::<windows_sys::Win32::Foundation::HANDLE>(),
            root_directory,
        );
        std::ptr::write_unaligned(
            buffer
                .as_mut_ptr()
                .add(std::mem::offset_of!(FileLinkInformation, file_name_length))
                .cast::<u32>(),
            u32::try_from(name_bytes)
                .map_err(|_| FsError::InvalidPath("transfer destination too long".into()))?,
        );
        std::ptr::copy_nonoverlapping(
            name.as_ptr().cast::<u8>(),
            buffer.as_mut_ptr().add(file_name_offset),
            name_bytes,
        );
    }
    Ok((buffer, total_u32))
}

#[cfg(windows)]
fn ensure_same_mount(file: &File, path: &Path, ws: &WorkspaceRoot) -> FsResult<ByHandleInfo> {
    let root = open_dir_nofollow(ws.root()).map_err(|source| FsError::Io {
        path: Some(ws.root().to_path_buf()),
        source,
    })?;
    let volume = volume_serial_of_handle(&root).map_err(|source| FsError::Io {
        path: Some(ws.root().to_path_buf()),
        source,
    })?;
    let info = by_handle_file_info(file).map_err(|source| FsError::Io {
        path: Some(path.to_path_buf()),
        source,
    })?;
    if info.volume_serial != volume {
        return Err(FsError::CrossMount(path.to_path_buf()));
    }
    Ok(info)
}

/// Internal narrow exception for a transfer artifact that was published from a
/// verified private part. The retained handle still receives every no-follow,
/// final-path, and cross-mount check; only the link-count check is deferred to
/// the authenticated immutable transfer-plan boundary.
pub(crate) fn open_regular_file_read_allow_hardlinks(
    ws: &WorkspaceRoot,
    rel: &Path,
) -> FsResult<(File, PathBuf)> {
    open_regular_file_read_with_alias_policy(ws, rel, true)
}

fn open_regular_file_read_with_alias_policy(
    ws: &WorkspaceRoot,
    rel: &Path,
    allow_hardlinks: bool,
) -> FsResult<(File, PathBuf)> {
    if !ws.enforce {
        let path = ws.resolve(rel)?;
        let file = File::open(&path).map_err(|source| FsError::Io {
            path: Some(path.clone()),
            source,
        })?;
        return Ok((file, path));
    }

    #[cfg(unix)]
    {
        unix::open_regular_file(ws, rel, allow_hardlinks)
    }
    #[cfg(windows)]
    {
        open_regular_file_windows(ws, rel, allow_hardlinks)
    }
}

#[cfg(windows)]
fn open_regular_file_windows(
    ws: &WorkspaceRoot,
    rel: &Path,
    allow_hardlinks: bool,
) -> FsResult<(File, PathBuf)> {
    let path = join_enforced_path(ws, rel)?;
    let file = open_existing_nofollow(&path, true, false).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            FsError::NotFound(path.clone())
        } else {
            FsError::Io {
                path: Some(path.clone()),
                source,
            }
        }
    })?;
    ensure_not_reparse_handle(&file, &path)?;
    let meta = file.metadata().map_err(|source| FsError::Io {
        path: Some(path.clone()),
        source,
    })?;
    if !meta.is_file() {
        return Err(FsError::NotAFile(path));
    }
    let final_path = ensure_handle_under_workspace(&file, ws)?;
    // After pathname custody, reject multi-link hardlinks and cross-mount inodes.
    if allow_hardlinks {
        ensure_same_mount(&file, &final_path, ws)?;
    } else {
        ensure_no_cross_boundary_alias(&file, &final_path, ws)?;
    }
    Ok((file, final_path))
}

/// Stat via opened handle identity (restricted) or path resolve (unrestricted).
#[cfg(windows)]
pub(crate) fn stat_enforced(
    ws: &WorkspaceRoot,
    rel: &Path,
    hash: bool,
) -> FsResult<crate::FileStat> {
    if !ws.enforce {
        // Unrestricted path uses the classic resolve path in the caller.
        return Err(FsError::InvalidPath(
            "stat_enforced called without enforce".into(),
        ));
    }

    let path = join_enforced_path(ws, rel)?;

    // Use symlink_metadata first so we can report symlink nodes without following.
    let meta = fs::symlink_metadata(&path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            FsError::NotFound(path.clone())
        } else {
            FsError::Io {
                path: Some(path.clone()),
                source,
            }
        }
    })?;
    let is_symlink = is_reparse_or_symlink(&meta);
    if is_symlink {
        // Restricted mode: surface the symlink node itself, never the target.
        return Ok(crate::FileStat {
            path: path.to_string_lossy().into_owned(),
            is_dir: false,
            is_file: false,
            is_symlink: true,
            size: meta.len(),
            sha256: None,
        });
    }

    if meta.is_dir() {
        let dir = open_dir_nofollow(&path).map_err(|source| FsError::Io {
            path: Some(path.clone()),
            source,
        })?;
        ensure_not_reparse_handle(&dir, &path)?;
        let final_path = ensure_handle_under_workspace(&dir, ws)?;
        return Ok(crate::FileStat {
            path: final_path.to_string_lossy().into_owned(),
            is_dir: true,
            is_file: false,
            is_symlink: false,
            size: 0,
            sha256: None,
        });
    }

    let (mut file, final_path) = open_regular_file_read(ws, rel)?;
    let size = file.metadata().map(|m| m.len()).unwrap_or(meta.len());
    let sha256 = if hash {
        Some(hash_open_file(&mut file, &final_path)?)
    } else {
        None
    };
    Ok(crate::FileStat {
        path: final_path.to_string_lossy().into_owned(),
        is_dir: false,
        is_file: true,
        is_symlink: false,
        size,
        sha256,
    })
}

pub(crate) fn hash_open_file(file: &mut File, path: &Path) -> FsResult<String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|source| FsError::Io {
            path: Some(path.to_path_buf()),
            source,
        })?;
    crate::hash_reader(file, path)
}

/// Read a bounded range from a custody-checked regular file handle.
pub(crate) fn read_range_enforced(
    ws: &WorkspaceRoot,
    rel: &Path,
    offset: u64,
    max_bytes: u64,
) -> FsResult<(Vec<u8>, u64, bool, PathBuf)> {
    let (mut file, final_path) = open_regular_file_read(ws, rel)?;
    let meta = file.metadata().map_err(|source| FsError::Io {
        path: Some(final_path.clone()),
        source,
    })?;
    let total = meta.len();
    if offset >= total {
        return Ok((Vec::new(), total, false, final_path));
    }
    let remaining = total - offset;
    let take = remaining.min(max_bytes);
    file.seek(SeekFrom::Start(offset))
        .map_err(|source| FsError::Io {
            path: Some(final_path.clone()),
            source,
        })?;
    let mut buf = vec![0_u8; usize::try_from(take).unwrap_or(usize::MAX)];
    let mut read_total = 0_usize;
    while read_total < buf.len() {
        match file.read(&mut buf[read_total..]) {
            Ok(0) => break,
            Ok(n) => read_total += n,
            Err(source) => {
                return Err(FsError::Io {
                    path: Some(final_path),
                    source,
                });
            }
        }
    }
    buf.truncate(read_total);
    let truncated = offset.saturating_add(read_total as u64) < total;
    Ok((buf, total, truncated, final_path))
}

/// Retain the exact pre-image through publication and reject observed identity
/// or content changes. Unix rename has no atomic compare-and-replace primitive.
struct PatchPreimage {
    file: File,
    meta: fs::Metadata,
    identity: OpenIdentity,
}

impl PatchPreimage {
    fn open(result: FsResult<File>, path: &Path) -> FsResult<Option<Self>> {
        let file = match result {
            Ok(file) => file,
            Err(FsError::NotFound(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        let meta = patch_metadata(&file, path)?;
        let identity = open_identity(&file, path)?;
        Ok(Some(Self {
            file,
            meta,
            identity,
        }))
    }

    fn verify(before: Option<&Self>, reopened: FsResult<File>, path: &Path) -> FsResult<()> {
        match (before, reopened) {
            (None, Err(FsError::NotFound(_))) => Ok(()),
            (Some(before), Ok(current)) if before.identity == open_identity(&current, path)? => {
                let meta = patch_metadata(&current, path)?;
                if meta.len() == before.meta.len()
                    && meta
                        .modified()
                        .ok()
                        .is_some_and(|time| before.meta.modified().ok() == Some(time))
                    && !change_time_differs(&before.meta, &meta)
                {
                    return Ok(());
                }
                Err(Self::changed(path))
            }
            (_, Err(err)) if !matches!(err, FsError::NotFound(_)) => Err(err),
            _ => Err(Self::changed(path)),
        }
    }

    fn changed(path: &Path) -> FsError {
        FsError::Patch(format!(
            "pre-image changed before replacement: {}",
            path.display()
        ))
    }
}

fn patch_metadata(file: &File, path: &Path) -> FsResult<fs::Metadata> {
    file.metadata().map_err(|source| FsError::Io {
        path: Some(path.to_path_buf()),
        source,
    })
}

#[cfg(unix)]
fn change_time_differs(before: &fs::Metadata, now: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (before.ctime(), before.ctime_nsec()) != (now.ctime(), now.ctime_nsec())
}

#[cfg(windows)]
fn change_time_differs(_before: &fs::Metadata, _now: &fs::Metadata) -> bool {
    // The retained pre-image denies write sharing on Windows.
    false
}

pub(crate) fn write_file_with_options(
    ws: &WorkspaceRoot,
    rel: &Path,
    data: &[u8],
    options: crate::WriteOptions,
) -> FsResult<PathBuf> {
    replace_file_enforced(ws, rel, false, options, |_, _| Ok(data))
}

pub(crate) fn patch_file_enforced<T: AsRef<[u8]>>(
    ws: &WorkspaceRoot,
    rel: &Path,
    transform: impl FnOnce(Option<&mut File>, &Path) -> FsResult<T>,
) -> FsResult<PathBuf> {
    replace_file_enforced(ws, rel, true, crate::WriteOptions::default(), transform)
}

#[cfg(unix)]
use unix::replace_file_enforced;

/// Ensure parent directory exists via component-wise mkdir + handle revalidation.
///
/// Never uses a single `create_dir_all` over an untrusted multi-component path:
/// each intermediate directory is created (if missing), opened nofollow, and
/// revalidated against the workspace root before descending. Returns the pinned
/// parent path **and** a held directory handle so the caller can re-check identity
/// immediately before rename (narrows TOCTOU vs drop-then-path-ops).
#[cfg(windows)]
fn ensure_parent_held(ws: &WorkspaceRoot, file_path: &Path) -> FsResult<(PathBuf, Vec<File>)> {
    let parent = file_path.parent().ok_or_else(|| {
        FsError::InvalidPath(format!("file path has no parent: {}", file_path.display()))
    })?;
    ensure_dir_tree_held(ws, parent)
}

/// Component-wise ensure `dir_path` exists under the workspace; return pinned path + handle.
#[cfg(windows)]
fn ensure_dir_tree_held(ws: &WorkspaceRoot, dir_path: &Path) -> FsResult<(PathBuf, Vec<File>)> {
    let comps = relative_components(&restricted_relative(ws, dir_path)?)?;

    let mut held = retain_workspace_ancestor_chain(ws, Path::new(""))?;
    let mut cur = ws.root().to_path_buf();

    for comp in comps {
        let next = cur.join(&comp);
        let io_error = |source| FsError::Io {
            path: Some(next.clone()),
            source,
        };
        let dir = match open_dir_nofollow_no_delete_share(&next) {
            Ok(dir) => dir,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match fs::create_dir(&next) {
                    Ok(()) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(err) => return Err(io_error(err)),
                }
                open_dir_nofollow_no_delete_share(&next).map_err(io_error)?
            }
            Err(err) => return Err(io_error(err)),
        };
        ensure_not_reparse_handle(&dir, &next)?;
        if !patch_metadata(&dir, &next)?.is_dir() {
            return Err(FsError::NotADirectory(next));
        }
        cur = ensure_handle_under_workspace(&dir, ws)?;
        held.push(dir);
    }
    Ok((cur, held))
}

#[cfg(windows)]
fn open_write_target(ws: &WorkspaceRoot, path: &Path, read: bool) -> FsResult<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let mut options = OpenOptions::new();
    if read {
        options
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE);
    } else {
        options
            .access_mode(0)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE | FILE_SHARE_WRITE);
    }
    let file = options
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                FsError::NotFound(path.to_path_buf())
            } else {
                FsError::Io {
                    path: Some(path.to_path_buf()),
                    source,
                }
            }
        })?;
    ensure_not_reparse_handle(&file, path)?;
    if !patch_metadata(&file, path)?.is_file() {
        return Err(FsError::NotAFile(path.to_path_buf()));
    }
    let final_path = ensure_handle_under_workspace(&file, ws)?;
    ensure_no_cross_boundary_alias(&file, &final_path, ws)?;
    Ok(file)
}

#[cfg(windows)]
fn replace_file_enforced<T: AsRef<[u8]>>(
    ws: &WorkspaceRoot,
    rel: &Path,
    check_preimage: bool,
    options: crate::WriteOptions,
    transform: impl FnOnce(Option<&mut File>, &Path) -> FsResult<T>,
) -> FsResult<PathBuf> {
    let rel = restricted_relative(ws, rel)?;
    let (parent, leaf) = rel.parent().zip(rel.file_name()).ok_or_else(|| {
        FsError::InvalidPath("operation requires a child of the workspace".into())
    })?;
    let path = ws.root().join(parent).join(leaf);
    let (parent_final, ancestors) = ensure_parent_held(ws, &path)?;
    let path = parent_final.join(leaf);
    let target = open_write_target(ws, &path, check_preimage);
    let mut before = if check_preimage {
        PatchPreimage::open(target, &path)?
    } else {
        match target {
            Ok(_) | Err(FsError::NotFound(_)) => {}
            Err(err) => return Err(err),
        }
        None
    };
    let data = transform(before.as_mut().map(|entry| &mut entry.file), &path)?;
    let parent_handle = ancestors
        .last()
        .ok_or_else(|| FsError::InvalidPath("empty workspace ancestry".into()))?;
    let (mut temp_file, temp_path) = tempfile::Builder::new()
        .prefix(".ownmesh-")
        .suffix(".tmp")
        .make_in(&parent_final, windows_rename::create_temp)
        .map_err(|source| FsError::Io {
            path: Some(parent_final),
            source,
        })?
        .into_parts();
    let result = (|| {
        let _ = ensure_handle_under_workspace(&temp_file, ws)?;
        temp_file
            .write_all(data.as_ref())
            .map_err(|source| FsError::Io {
                path: Some(temp_path.to_path_buf()),
                source,
            })?;
        if options.durable {
            temp_file.sync_data().map_err(|source| FsError::Io {
                path: Some(temp_path.to_path_buf()),
                source,
            })?;
        }
        let target = open_write_target(ws, &path, check_preimage);
        if check_preimage {
            PatchPreimage::verify(before.as_ref(), target, &path)?;
        } else {
            match target {
                Ok(_) | Err(FsError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }
        // Rename the exact temp handle into the retained parent. Keep the
        // write-denying pre-image alive across replacement.
        windows_rename::rename(
            &temp_file,
            parent_handle,
            leaf,
            !check_preimage || before.is_some(),
        )
        .map_err(|source| FsError::Io {
            path: Some(path),
            source,
        })?;
        ensure_handle_under_workspace(&temp_file, ws)
    })();
    // Close the delete-denying temp handle before trying to clean its name.
    drop(temp_file);
    drop(temp_path);
    result
}

/// Open + revalidate a directory handle under the workspace. The returned
/// `File` MUST be held across any subsequent enumeration so a rename/symlink
/// replacement of the directory name cannot retarget the listing.
#[cfg(windows)]
pub(crate) fn open_dir_enforced(ws: &WorkspaceRoot, rel: &Path) -> FsResult<(File, PathBuf)> {
    let path = join_enforced_path(ws, rel)?;
    let dir = open_dir_nofollow(&path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            FsError::NotFound(path.clone())
        } else {
            FsError::Io {
                path: Some(path.clone()),
                source,
            }
        }
    })?;
    ensure_not_reparse_handle(&dir, &path)?;
    let meta = dir.metadata().map_err(|source| FsError::Io {
        path: Some(path.clone()),
        source,
    })?;
    if !meta.is_dir() {
        return Err(FsError::NotADirectory(path));
    }
    let final_path = ensure_handle_under_workspace(&dir, ws)?;
    Ok((dir, final_path))
}

/// List directory after opening + revalidating the directory handle.
///
/// Prefer [`open_dir_enforced`] when the handle must remain
/// open across the side-effect boundary. This path-only helper is for callers
/// that only need a revalidated cwd path (e.g. git spawn).
pub(crate) fn resolve_dir_enforced(ws: &WorkspaceRoot, rel: &Path) -> FsResult<PathBuf> {
    let (_dir, path) = open_dir_enforced(ws, rel)?;
    Ok(path)
}

/// Stable open-file identity used to detect path replacement races.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(windows)]
    volume_serial: u32,
    #[cfg(windows)]
    file_index_high: u32,
    #[cfg(windows)]
    file_index_low: u32,
}

fn open_identity(file: &File, path: &Path) -> FsResult<OpenIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata().map_err(|source| FsError::Io {
            path: Some(path.to_path_buf()),
            source,
        })?;
        Ok(OpenIdentity {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        let info = by_handle_file_info(file).map_err(|source| FsError::Io {
            path: Some(path.to_path_buf()),
            source,
        })?;
        Ok(OpenIdentity {
            volume_serial: info.volume_serial,
            file_index_high: info.file_index_high,
            file_index_low: info.file_index_low,
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, path);
        Err(FsError::InvalidPath(
            "open identity unsupported on this platform".into(),
        ))
    }
}

/// One directory child observed through a held directory handle.
#[derive(Debug, Clone)]
pub(crate) struct HeldDirChild {
    pub name: std::ffi::OsString,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: Option<u64>,
}

#[cfg(windows)]
fn for_each_child(
    dir: &File,
    path: &Path,
    visit: impl FnMut(HeldDirChild) -> FsResult<()>,
) -> FsResult<()> {
    for_each_child_windows(dir, visit)?;
    // Refuse a listing from a directory that was rehomed during enumeration.
    let probe =
        open_dir_nofollow(path).map_err(|_| FsError::SymlinkOrReparse(path.to_path_buf()))?;
    ensure_not_reparse_handle(&probe, path)?;
    if open_identity(&probe, path)? != open_identity(dir, path)? {
        return Err(FsError::SymlinkOrReparse(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(unix)]
use unix::for_each_child;

#[cfg(windows)]
fn for_each_child_windows(
    dir: &File,
    mut visit: impl FnMut(HeldDirChild) -> FsResult<()>,
) -> FsResult<()> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_NO_MORE_FILES, FALSE, HANDLE, WIN32_ERROR,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, GetFileInformationByHandleEx,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ID_BOTH_DIR_INFO,
    };

    #[allow(clippy::cast_possible_truncation)]
    let handle = dir.as_raw_handle() as HANDLE;
    // 64 KiB buffer is enough for many entries per syscall without unbounded alloc.
    let mut buf = vec![0u8; 64 * 1024];
    let mut restart = true;
    loop {
        let class = if restart {
            FileIdBothDirectoryRestartInfo
        } else {
            FileIdBothDirectoryInfo
        };
        let buf_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let ok = unsafe {
            GetFileInformationByHandleEx(handle, class, buf.as_mut_ptr().cast(), buf_len)
        };
        if ok == FALSE {
            let err: WIN32_ERROR = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(FsError::Io {
                path: None,
                source: std::io::Error::from_raw_os_error(err.cast_signed()),
            });
        }
        restart = false;
        let mut offset = 0usize;
        loop {
            if offset + std::mem::size_of::<FILE_ID_BOTH_DIR_INFO>() > buf.len() {
                break;
            }
            // Copy header via unaligned read — buffer is byte-aligned only.
            let mut header = FILE_ID_BOTH_DIR_INFO {
                NextEntryOffset: 0,
                FileIndex: 0,
                CreationTime: 0,
                LastAccessTime: 0,
                LastWriteTime: 0,
                ChangeTime: 0,
                EndOfFile: 0,
                AllocationSize: 0,
                FileAttributes: 0,
                FileNameLength: 0,
                EaSize: 0,
                ShortNameLength: 0,
                ShortName: [0; 12],
                FileId: 0,
                FileName: [0; 1],
            };
            // SAFETY: offset checked against buffer length above.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    buf.as_ptr().add(offset),
                    std::ptr::from_mut(&mut header).cast::<u8>(),
                    std::mem::size_of::<FILE_ID_BOTH_DIR_INFO>(),
                );
            }
            let name_bytes = usize::try_from(header.FileNameLength).unwrap_or(0);
            let name_start = offset + std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
            let name_u16_len = name_bytes / 2;
            if name_start.saturating_add(name_bytes) > buf.len() {
                break;
            }
            // Decode UTF-16LE name without requiring u16 alignment of the byte buffer.
            let mut name_u16 = vec![0u16; name_u16_len];
            for (i, slot) in name_u16.iter_mut().enumerate() {
                let b0 = buf[name_start + i * 2];
                let b1 = buf[name_start + i * 2 + 1];
                *slot = u16::from_le_bytes([b0, b1]);
            }
            let name = std::ffi::OsString::from_wide(&name_u16);
            if name != "." && name != ".." {
                let attrs = header.FileAttributes;
                let is_reparse = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0;
                let is_dir = attrs & FILE_ATTRIBUTE_DIRECTORY != 0;
                let size = if !is_dir && !is_reparse && header.EndOfFile >= 0 {
                    Some(header.EndOfFile.cast_unsigned())
                } else {
                    None
                };
                visit(HeldDirChild {
                    name,
                    // Treat reparse points as symlinks, not traversable dirs.
                    is_dir: is_dir && !is_reparse,
                    is_symlink: is_reparse,
                    size,
                })?;
            }
            if header.NextEntryOffset == 0 {
                break;
            }
            offset = offset.saturating_add(usize::try_from(header.NextEntryOffset).unwrap_or(0));
            if offset >= buf.len() {
                break;
            }
        }
    }
    Ok(())
}

/// Recursive handle-held walk for restricted listings. Does not follow
/// symlink/reparse children as directories.
pub(crate) fn walk_dir_held<F>(
    ws: &WorkspaceRoot,
    dir: &File,
    path: &Path,
    recursive: bool,
    mut on_entry: F,
) -> FsResult<()>
where
    F: FnMut(crate::DirEntryInfo) -> FsResult<()>,
{
    fn walk_level<F>(
        ws: &WorkspaceRoot,
        dir: &File,
        path: &Path,
        recursive: bool,
        depth: usize,
        on_entry: &mut F,
    ) -> FsResult<()>
    where
        F: FnMut(crate::DirEntryInfo) -> FsResult<()>,
    {
        if strip_workspace_root(path, ws.root()).is_none() {
            return Err(FsError::EscapesWorkspace(path.to_path_buf()));
        }
        if depth >= MAX_COMPONENTS {
            return Err(FsError::EntryLimit);
        }
        for_each_child(dir, path, |child| {
            let child_path = path.join(&child.name);
            let info = crate::DirEntryInfo {
                name: child.name.to_string_lossy().into_owned(),
                path: child_path.to_string_lossy().into_owned(),
                is_dir: child.is_dir,
                is_symlink: child.is_symlink,
                size: child.size,
            };
            on_entry(info)?;
            if recursive && child.is_dir && !child.is_symlink {
                #[cfg(unix)]
                let child_dir = unix::open_child_dir(dir, Path::new(&child.name), &child_path)?;
                #[cfg(windows)]
                let (child_dir, child_path) = open_dir_enforced(ws, &child_path)?;
                walk_level(ws, &child_dir, &child_path, true, depth + 1, on_entry)?;
            }
            Ok(())
        })
    }
    walk_level(ws, dir, path, recursive, 0, &mut on_entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_file_enforced(ws: &WorkspaceRoot, rel: &Path, data: &[u8]) -> FsResult<PathBuf> {
        write_file_with_options(ws, rel, data, crate::WriteOptions::default())
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_matches_the_target_abi() {
        assert_eq!(libc_o_nofollow(), libc::O_NOFOLLOW);
    }
    use tempfile::tempdir;

    #[test]
    fn relative_components_reject_escape() {
        let err = relative_components(Path::new("../x")).unwrap_err();
        assert!(matches!(err, FsError::EscapesWorkspace(_)));
    }

    #[test]
    fn read_rejects_symlink_replacement_style_escape() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), b"top-secret").unwrap();
        fs::write(root.path().join("safe.txt"), b"safe").unwrap();

        let ws = WorkspaceRoot::new(root.path(), true).unwrap();
        let (mut f, _) = open_regular_file_read(&ws, Path::new("safe.txt")).unwrap();
        let mut buf = String::new();
        f.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "safe");

        // Replace safe.txt with a symlink/junction to the outside secret when the
        // platform supports it. Restricted read must fail closed (no secret bytes).
        fs::remove_file(root.path().join("safe.txt")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside.path().join("secret.txt"),
                root.path().join("safe.txt"),
            )
            .unwrap();
            let err = open_regular_file_read(&ws, Path::new("safe.txt")).unwrap_err();
            assert!(
                matches!(
                    err,
                    FsError::SymlinkOrReparse(_)
                        | FsError::EscapesWorkspace(_)
                        | FsError::NotAFile(_)
                ),
                "symlink escape must fail closed: {err:?}"
            );
        }
        #[cfg(windows)]
        {
            // Try a Windows symlink; if the process lacks privilege, skip.
            let link = root.path().join("safe.txt");
            let target = outside.path().join("secret.txt");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .status();
            if matches!(status, Ok(s) if s.success()) {
                let err = open_regular_file_read(&ws, Path::new("safe.txt")).unwrap_err();
                assert!(
                    matches!(
                        err,
                        FsError::SymlinkOrReparse(_)
                            | FsError::EscapesWorkspace(_)
                            | FsError::NotAFile(_)
                            | FsError::Io { .. }
                    ),
                    "reparse escape must fail closed: {err:?}"
                );
            }
        }
    }

    #[test]
    fn hardlink_to_outside_file_rejected_when_enforced() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_file = outside.path().join("secret.txt");
        fs::write(&outside_file, b"top-secret").unwrap();

        let inside_link = root.path().join("alias.txt");
        #[cfg(unix)]
        {
            std::fs::hard_link(&outside_file, &inside_link).unwrap();
        }
        #[cfg(windows)]
        {
            // CreateHardLinkW via std::fs::hard_link (stable on modern Rust).
            if let Err(err) = std::fs::hard_link(&outside_file, &inside_link) {
                // Some Windows environments disallow hardlinks across dirs/volumes.
                eprintln!("skip hardlink test: {err}");
                return;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            return;
        }

        let ws = WorkspaceRoot::new(root.path(), true).unwrap();
        let err = open_regular_file_read(&ws, Path::new("alias.txt")).unwrap_err();
        assert!(
            matches!(
                err,
                FsError::CrossBoundaryHardlink(_) | FsError::CrossMount(_)
            ),
            "outside hardlink must fail closed: {err:?}"
        );
        // Ensure we never returned outside bytes through a successful open.
        assert!(
            fs::read(&inside_link).unwrap() == b"top-secret",
            "fixture hardlink should still resolve on disk"
        );
    }

    #[test]
    fn hardlink_within_workspace_also_fail_closed_when_multi_link() {
        // Restricted policy is fail-closed on nlink>1 (no portable all-names check).
        let root = tempdir().unwrap();
        fs::write(root.path().join("a.txt"), b"shared").unwrap();
        #[cfg(unix)]
        std::fs::hard_link(root.path().join("a.txt"), root.path().join("b.txt")).unwrap();
        #[cfg(windows)]
        {
            if std::fs::hard_link(root.path().join("a.txt"), root.path().join("b.txt")).is_err() {
                return;
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            return;
        }
        let ws = WorkspaceRoot::new(root.path(), true).unwrap();
        let err = open_regular_file_read(&ws, Path::new("a.txt")).unwrap_err();
        assert!(
            matches!(err, FsError::CrossBoundaryHardlink(_)),
            "multi-link inode must fail closed in restricted mode: {err:?}"
        );
    }

    #[test]
    fn write_nested_creates_parents_component_wise_under_root() {
        let root = tempdir().unwrap();
        let ws = WorkspaceRoot::new(root.path(), true).unwrap();
        let final_path =
            write_file_enforced(&ws, Path::new("a/b/c.txt"), b"nested-ok").expect("write");
        assert!(final_path.starts_with(root.path()) || final_path.starts_with(ws.root()));
        assert_eq!(
            fs::read(root.path().join("a/b/c.txt")).unwrap(),
            b"nested-ok"
        );
    }

    #[test]
    fn write_rejects_when_parent_replaced_by_symlink_before_publish() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::create_dir_all(root.path().join("safe")).unwrap();
        let ws = WorkspaceRoot::new(root.path(), true).unwrap();

        // First write establishes custody path.
        write_file_enforced(&ws, Path::new("safe/file.txt"), b"v1").unwrap();

        // Replace parent dir with a symlink/junction pointing outside.
        let _ = fs::remove_file(root.path().join("safe/file.txt"));
        let _ = fs::remove_dir_all(root.path().join("safe"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), root.path().join("safe")).unwrap();
            let err = write_file_enforced(&ws, Path::new("safe/file.txt"), b"pwned").unwrap_err();
            assert!(
                matches!(
                    err,
                    FsError::SymlinkOrReparse(_)
                        | FsError::EscapesWorkspace(_)
                        | FsError::NotADirectory(_)
                ),
                "symlink parent must fail closed: {err:?}"
            );
            // Outside must not receive the payload.
            assert!(
                fs::read_dir(outside.path()).unwrap().next().is_none()
                    || fs::read(outside.path().join("file.txt")).is_err(),
                "must not write outside workspace"
            );
        }
        #[cfg(windows)]
        {
            let link = root.path().join("safe");
            let target = outside.path();
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &target.to_string_lossy(),
                ])
                .status();
            if matches!(status, Ok(s) if s.success()) {
                let err =
                    write_file_enforced(&ws, Path::new("safe/file.txt"), b"pwned").unwrap_err();
                assert!(
                    matches!(
                        err,
                        FsError::SymlinkOrReparse(_)
                            | FsError::EscapesWorkspace(_)
                            | FsError::Io { .. }
                    ),
                    "junction parent must fail closed: {err:?}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restricted_retained_parent_publish_is_explicitly_unsupported_on_linux() {
        use std::os::unix::fs::symlink;

        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let safe = root.path().join("safe");
        fs::create_dir(&safe).unwrap();
        let source_path = root.path().join("private.part");
        fs::write(&source_path, b"verified private bytes").unwrap();
        let source = File::open(&source_path).unwrap();
        let ws = WorkspaceRoot::new(root.path(), true).unwrap();

        // Retain an attested parent, then move its lexical name and replace
        // that name with an attacker-controlled symlink before the link call.
        let parent = open_dir_nofollow(&safe).unwrap();
        let parent_final = ensure_handle_under_workspace(&parent, &ws).unwrap();
        let held = root.path().join("safe-held");
        fs::rename(&safe, &held).unwrap();
        symlink(outside.path(), &safe).unwrap();

        let error = publish_retained_file_to_parent(
            &parent,
            &parent_final,
            &"artifact.bin".into(),
            &source,
            false,
        )
        .unwrap_err();

        assert!(
            matches!(error, FsError::InvalidPath(_)),
            "Linux restricted publication must fail closed: {error:?}"
        );
        assert!(
            !held.join("artifact.bin").exists() && !outside.path().join("artifact.bin").exists(),
            "unsupported restricted publish must create no artifact"
        );
    }

    #[cfg(windows)]
    fn open_delete_capable_source(path: &Path) -> File {
        use std::os::windows::ffi::OsStrExt;
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            FILE_SHARE_WRITE, OPEN_EXISTING,
        };

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | 0x0001_0000, // DELETE
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE, "open DELETE-capable source");
        unsafe { File::from_raw_handle(handle) }
    }

    #[cfg(windows)]
    #[test]
    fn file_link_information_buffer_has_a_real_trailing_wchar() {
        use windows_sys::Win32::Foundation::HANDLE;

        let file_name_offset = std::mem::offset_of!(FileLinkInformation, file_name);
        assert_eq!(
            file_name_offset,
            std::mem::offset_of!(FileLinkInformation, file_name_length)
                + std::mem::size_of::<u32>()
        );
        assert!(
            std::mem::size_of::<FileLinkInformation>()
                >= file_name_offset + std::mem::size_of::<u16>(),
            "the native ABI must include WCHAR[1] on both x86 and x64"
        );
        for name in [
            &[u16::from(b'a')][..],
            &[u16::from(b'a'), u16::from(b'b'), u16::from(b'c')][..],
        ] {
            let (buffer, total) =
                file_link_information_buffer(std::ptr::null_mut::<u8>() as HANDLE, name, false)
                    .unwrap();
            assert_eq!(buffer.len(), file_name_offset + std::mem::size_of_val(name));
            assert_eq!(usize::try_from(total).unwrap(), buffer.len());
            let copied = name
                .iter()
                .enumerate()
                .map(|(index, _)| unsafe {
                    std::ptr::read_unaligned(
                        buffer
                            .as_ptr()
                            .add(file_name_offset + index * std::mem::size_of::<u16>())
                            .cast::<u16>(),
                    )
                })
                .collect::<Vec<_>>();
            assert_eq!(copied, name);
        }
    }

    #[cfg(windows)]
    #[test]
    fn retained_parent_publish_windows_blocks_ancestor_rehome_and_publishes_normally() {
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let safe = root.path().join("safe");
        fs::create_dir(&safe).unwrap();
        let source_path = root.path().join("private.part");
        fs::write(&source_path, b"verified private bytes").unwrap();
        let source = open_delete_capable_source(&source_path);
        let ws = WorkspaceRoot::new(root.path(), true).unwrap();
        // Prove a normal supported publish first.  The source can be linked
        // repeatedly, so the second publish below exercises the adversarial
        // case without weakening this positive assertion.
        publish_retained_file_no_replace(&ws, Path::new("safe/normal.bin"), &source)
            .expect("normal restricted FileLinkInfo publish must succeed");
        assert_eq!(
            fs::read(safe.join("normal.bin")).unwrap(),
            b"verified private bytes"
        );

        let ancestors = retain_workspace_ancestor_chain(&ws, Path::new("safe")).unwrap();
        let parent = ancestors.last().unwrap();
        let parent_final = ensure_handle_under_workspace(parent, &ws).unwrap();
        let held = root.path().join("safe-held");

        assert!(
            fs::rename(&safe, &held).is_err(),
            "delete-denying ancestry handles must block a parent rehome"
        );
        let junction = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &safe.to_string_lossy(),
                &outside.path().to_string_lossy(),
            ])
            .status();
        assert!(
            !matches!(junction, Ok(status) if status.success()),
            "a protected lexical parent cannot be replaced by a junction"
        );

        publish_retained_file_to_parent(
            parent,
            &parent_final,
            &"artifact.bin".into(),
            &source,
            false,
        )
        .expect("protected retained-parent FileLinkInfo publish must succeed");
        assert!(
            !outside.path().join("artifact.bin").exists(),
            "FileLinkInfo RootDirectory must never publish through the junction"
        );
        assert_eq!(
            fs::read(safe.join("artifact.bin")).unwrap(),
            b"verified private bytes"
        );
    }

    #[test]
    fn list_dir_rename_to_outside_symlink_fails_closed() {
        use crate::list_dir_page;
        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), b"top-secret").unwrap();
        let sub = root.path().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("inside.txt"), b"safe").unwrap();
        fs::write(outside.path().join("leaked.txt"), b"leak").unwrap();

        let ws = WorkspaceRoot::new(root.path(), true).unwrap();
        let page = list_dir_page(&ws, "sub", false, 50, None).unwrap();
        assert!(page.entries.iter().any(|e| e.name == "inside.txt"));

        // Simulate TOCTOU: rename checked dir out and replace name with symlink/junction.
        let moved = root.path().join("sub-moved");
        fs::rename(&sub, &moved).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), root.path().join("sub")).unwrap();
            let err = list_dir_page(&ws, "sub", false, 50, None).unwrap_err();
            assert!(
                matches!(
                    err,
                    FsError::SymlinkOrReparse(_)
                        | FsError::EscapesWorkspace(_)
                        | FsError::NotADirectory(_)
                ),
                "rename-to-symlink must fail closed: {err:?}"
            );
        }
        #[cfg(windows)]
        {
            let link = root.path().join("sub");
            let ok = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &outside.path().to_string_lossy(),
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                eprintln!("skip windows junction list race test (mklink failed)");
                return;
            }
            let err = list_dir_page(&ws, "sub", false, 50, None).unwrap_err();
            assert!(
                matches!(
                    err,
                    FsError::SymlinkOrReparse(_)
                        | FsError::EscapesWorkspace(_)
                        | FsError::NotADirectory(_)
                ),
                "rename-to-junction must fail closed: {err:?}"
            );
        }
    }
}
