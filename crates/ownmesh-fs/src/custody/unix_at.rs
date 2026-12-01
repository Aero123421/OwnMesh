//! Small descriptor-relative Unix syscall wrappers.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub(super) const DIR_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;

pub(super) fn name(s: &OsStr) -> io::Result<CString> {
    CString::new(s.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

fn file_from_result(fd: libc::c_int) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful open returned a new owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn check_rc(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn open_at(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    let flags = flags | libc::O_CLOEXEC | super::libc_o_nofollow();
    // SAFETY: dir remains open, name is NUL-terminated, and mode is supplied for O_CREAT.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags,
            libc::c_uint::from(0o666_u16),
        )
    };
    file_from_result(fd)
}

#[cfg(target_os = "linux")]
fn openat2(dir: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
    // SAFETY: open_how contains only integer fields; zero also initializes
    // any reserved fields required by the kernel ABI.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = u64::from((flags | libc::O_CLOEXEC | super::libc_o_nofollow()).cast_unsigned());
    if flags & libc::O_CREAT != 0 {
        how.mode = 0o666;
    }
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    // SAFETY: the descriptor and C string are live, and how has the kernel ABI layout.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &raw const how,
            std::mem::size_of_val(&how),
        )
    };
    file_from_result(libc::c_int::try_from(ret).map_err(io::Error::other)?)
}

fn same_mount(parent: &File, child: &File) -> io::Result<()> {
    if parent.metadata()?.dev() != child.metadata()?.dev() {
        return Err(io::Error::from_raw_os_error(libc::EXDEV));
    }
    // st_dev alone cannot detect a bind mount. Linux exposes the mount ID
    // in fdinfo even on kernels too old to support openat2.
    #[cfg(target_os = "linux")]
    if mount_id(parent)? != mount_id(child)? {
        return Err(io::Error::from_raw_os_error(libc::EXDEV));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn mount_id(file: &File) -> io::Result<u64> {
    std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?
        .lines()
        .find_map(|line| {
            line.strip_prefix("mnt_id:")
                .and_then(|id| id.trim().parse().ok())
        })
        .ok_or_else(|| io::Error::other("missing descriptor mount ID"))
}

/// `rel` is already normalized (only normal components), with an empty path
/// denoting the supplied directory. Never fall back after an authorization error.
pub(super) fn open_beneath(dir: &File, rel: &Path, flags: libc::c_int) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        let path = if rel.as_os_str().is_empty() {
            c".".to_owned()
        } else {
            name(rel.as_os_str())?
        };
        match openat2(dir, &path, flags) {
            Err(err) if openat2_unavailable(&err) => {}
            result => return result,
        }
    }
    open_componentwise(dir, rel, flags)
}

/// `openat2` itself is missing (`ENOSYS`, kernel < 5.6) or filtered: Docker
/// and Kubernetes `RuntimeDefault` seccomp profiles answer unknown syscalls
/// with `EPERM` (#416 P1). The component-wise walk enforces the same
/// beneath/no-symlink rules, so falling back never widens access; an
/// `EPERM` from the open itself simply recurs there.
#[cfg(target_os = "linux")]
fn openat2_unavailable(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EPERM))
}

fn open_componentwise(dir: &File, rel: &Path, flags: libc::c_int) -> io::Result<File> {
    let mut held = None;
    let mut parts = rel.iter().peekable();
    while let Some(part) = parts.next() {
        let parent = held.as_ref().unwrap_or(dir);
        let child = open_at(
            parent,
            &name(part)?,
            if parts.peek().is_none() {
                flags
            } else {
                DIR_FLAGS
            },
        )?;
        same_mount(parent, &child)?;
        held = Some(child);
    }
    match held {
        Some(file) => Ok(file),
        None => open_at(dir, c".", flags),
    }
}

pub(super) fn stat_file(file: &File) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::uninit();
    // SAFETY: the descriptor is live and fstat initializes stat on success.
    check_rc(unsafe { libc::fstat(file.as_raw_fd(), stat.as_mut_ptr()) })?;
    // SAFETY: fstat succeeded.
    Ok(unsafe { stat.assume_init() })
}

pub(super) fn stat_at(dir: &File, name: &CStr) -> io::Result<libc::stat> {
    let mut stat = MaybeUninit::uninit();
    // SAFETY: name is a C string and fstatat initializes stat on success.
    check_rc(unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    // SAFETY: fstatat succeeded.
    Ok(unsafe { stat.assume_init() })
}

pub(super) fn mkdir_at(dir: &File, name: &CStr) -> io::Result<()> {
    // SAFETY: dir and the C string are live for the call.
    check_rc(unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o777) })
}

pub(super) fn unlink_at(dir: &File, name: &CStr, is_dir: bool) -> io::Result<()> {
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: dir and the C string are live for the call.
    check_rc(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) })
}

pub(super) fn rename_at(dir: &File, from: &CStr, to: &CStr) -> io::Result<()> {
    // SAFETY: dir is held and both C strings are live for the call.
    check_rc(unsafe {
        libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr())
    })
}

pub(super) fn link_at(dir: &File, from: &CStr, to: &CStr) -> io::Result<()> {
    // SAFETY: dir is held and both C strings are live for the call.
    check_rc(unsafe {
        libc::linkat(
            dir.as_raw_fd(),
            from.as_ptr(),
            dir.as_raw_fd(),
            to.as_ptr(),
            0,
        )
    })
}

struct DirStream(*mut libc::DIR);

impl Drop for DirStream {
    fn drop(&mut self) {
        // SAFETY: this stream owns the descriptor accepted by fdopendir.
        unsafe { libc::closedir(self.0) };
    }
}

pub(super) fn for_each_name(
    dir: &File,
    mut visit: impl FnMut(OsString, u8) -> crate::FsResult<()>,
) -> crate::FsResult<()> {
    let error = |source| crate::FsError::Io { path: None, source };
    // A separate open description avoids sharing the caller's readdir offset.
    let fd = open_at(dir, c".", DIR_FLAGS).map_err(error)?.into_raw_fd();
    // SAFETY: fd is a freshly opened directory descriptor; ownership transfers on success.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: fdopendir failed and did not take ownership.
        unsafe { libc::close(fd) };
        return Err(error(err));
    }
    let stream = DirStream(stream);
    loop {
        // SAFETY: both the directory stream and this thread's errno are live.
        // Reset errno to distinguish EOF from failure.
        let entry = unsafe {
            *errno_ptr() = 0;
            libc::readdir(stream.0)
        };
        if entry.is_null() {
            let err = io::Error::last_os_error();
            return if err.raw_os_error() == Some(0) {
                Ok(())
            } else {
                Err(error(err))
            };
        }
        // SAFETY: readdir returned a dirent with a NUL-terminated name, valid until the next call.
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes != b"." && bytes != b".." {
            // SAFETY: the dirent is live until the next readdir on this stream.
            let kind = unsafe { (*entry).d_type };
            visit(OsString::from_vec(bytes.to_vec()), kind)?;
        }
    }
}

// libc exposes the thread-local errno accessor under different platform names.
#[cfg(target_os = "solaris")]
use libc::___errno as errno_ptr;
#[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
use libc::__errno as errno_ptr;
#[cfg(any(
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "hurd",
    target_os = "emscripten"
))]
use libc::__errno_location as errno_ptr;
#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
use libc::__error as errno_ptr;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn fallback_refuses_symlinks_in_every_component() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        std::fs::write(dir.path().join("real/file"), b"test").unwrap();
        symlink("real", dir.path().join("link")).unwrap();
        symlink("file", dir.path().join("real/link")).unwrap();
        let root = File::open(dir.path()).unwrap();
        assert!(open_componentwise(&root, Path::new("real/file"), libc::O_RDONLY).is_ok());
        for rel in ["link/file", "real/link"] {
            assert!(open_componentwise(&root, Path::new(rel), libc::O_RDONLY).is_err());
        }
    }

    /// #416 P1: container seccomp `EPERM` falls back like a missing syscall;
    /// authorization and resolution errors never do.
    #[cfg(target_os = "linux")]
    #[test]
    fn openat2_fallback_covers_enosys_and_seccomp_eperm_only() {
        for errno in [libc::ENOSYS, libc::EPERM] {
            assert!(openat2_unavailable(&io::Error::from_raw_os_error(errno)));
        }
        for errno in [libc::EACCES, libc::EXDEV, libc::ELOOP, libc::ENOENT] {
            assert!(!openat2_unavailable(&io::Error::from_raw_os_error(errno)));
        }
    }
}
