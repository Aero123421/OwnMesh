//! Unix descriptor I/O for portable process hosts.

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use std::fs::File;
use std::io;
use std::os::fd::{FromRawFd, RawFd};
use std::time::Duration;

/// Duplicate a live master descriptor exported by the PTY backend. The caller
/// should keep the source open for this call. Nonblocking mode applies to the
/// shared open file description, including the original descriptor.
pub fn duplicate_nonblocking_fd(fd: RawFd) -> io::Result<File> {
    // SAFETY: fcntl takes a numeric descriptor and rejects invalid ones. On
    // success F_DUPFD_CLOEXEC allocates a fresh descriptor owned by this call.
    let duplicated = unsafe { nix::libc::fcntl(fd, nix::libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fcntl returned a fresh owned file descriptor.
    let file = unsafe { File::from_raw_fd(duplicated) };
    set_nonblocking(&file)?;
    Ok(file)
}

/// Switch a pipe or PTY to nonblocking I/O while preserving its other flags.
pub fn set_nonblocking(file: &File) -> io::Result<()> {
    fcntl_setfl(file, fcntl_getfl(file)? | OFlags::NONBLOCK)?;
    Ok(())
}

/// Wait until a descriptor can make progress (including EOF/HUP), with a
/// finite wakeup to recheck cancellation. `write` selects the direction.
pub fn wait_ready(file: &File, write: bool, timeout: Duration) -> io::Result<()> {
    let interest = if write { PollFlags::OUT } else { PollFlags::IN };
    let timeout = Timespec::try_from(timeout).map_err(|_| io::ErrorKind::InvalidInput)?;
    match poll(&mut [PollFd::new(file, interest)], Some(&timeout)) {
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(error.into()),
    }
}
