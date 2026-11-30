use ownmesh_exec::unix_io::{duplicate_nonblocking_fd, set_nonblocking, wait_ready};
use portable_pty::MasterPty;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

// Readiness wakes on incoming bytes; this timeout is only for shutdown when
// an escaped descendant holds an idle slave or pipe open.
const STOP_CHECK: Duration = Duration::from_millis(50);
const WRITE_BUDGET: Duration = Duration::from_secs(2);

pub(super) struct Reader {
    file: File,
    stop: Arc<AtomicBool>,
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while !self.stop.load(Ordering::SeqCst) {
            match self.file.read(buf) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait_ready(&self.file, false, STOP_CHECK)?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
        Ok(0)
    }
}

pub(super) fn pipe(pipe: impl Into<OwnedFd>) -> io::Result<File> {
    let file = File::from(pipe.into());
    set_nonblocking(&file)?;
    Ok(file)
}

impl Reader {
    pub(super) fn new(file: File, stop: &Arc<AtomicBool>) -> Self {
        Self {
            file,
            stop: Arc::clone(stop),
        }
    }
}

pub(super) fn pty(master: &dyn MasterPty, stop: &Arc<AtomicBool>) -> io::Result<(Reader, File)> {
    let fd = master.as_raw_fd().ok_or(io::ErrorKind::Unsupported)?;
    let writer = duplicate_nonblocking_fd(fd)?;
    Ok((Reader::new(writer.try_clone()?, stop), writer))
}

pub(super) fn write_frame(file: &mut File, stop: &AtomicBool, mut bytes: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + WRITE_BUDGET;
    while !bytes.is_empty() {
        if stop.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match file.write(bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = &bytes[n..],
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                wait_ready(file, true, remaining.min(STOP_CHECK))?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
