//! Linux descriptor-bound process launch, with all argv/envp allocation before fork.

use crate::{ExecError, ExecResult};
use std::ffi::CString;
use std::fs::File;
use tokio::process::Command;

fn close_inherited_fds_cloexec(exec_fd: std::os::fd::RawFd, script_fd: Option<std::os::fd::RawFd>) {
    use nix::libc::{c_int, c_long, c_uint, c_ulong, fcntl, syscall, FD_CLOEXEC, F_SETFD};

    // Linux universal syscall number for `close_range(2)` across all
    // architectures (added in Linux 5.9; `CLOSE_RANGE_CLOEXEC` in Linux 5.11).
    const SYS_CLOSE_RANGE: c_long = 436;
    const CLOSE_RANGE_CLOEXEC: c_ulong = 1 << 2;
    const FALLBACK_MAX_FD: c_int = 65_536;

    let mark_range = |first: c_uint, last: c_uint| -> bool {
        if first > last {
            return true;
        }
        // SAFETY: `close_range(2)` is async-signal-safe and takes three integer
        // arguments (`first`, `last`, `flags`) widened to `c_ulong` for variadic
        // `syscall(2)` ABI portability, with no pointers.
        // `CLOSE_RANGE_CLOEXEC` marks inherited descriptors close-on-exec
        // without closing Rust std's internal error pipe before `fexecve` runs.
        let rc = unsafe {
            syscall(
                SYS_CLOSE_RANGE,
                c_ulong::from(first),
                c_ulong::from(last),
                CLOSE_RANGE_CLOEXEC,
            )
        };
        rc == 0
    };

    let mut keep = [exec_fd, script_fd.unwrap_or(exec_fd)];
    if keep[0] > keep[1] {
        keep.swap(0, 1);
    }

    let mut all_ok = true;
    let mut cursor: c_uint = 3;
    let mut exhausted = false;
    for keep_fd in keep {
        if keep_fd < 3 {
            continue;
        }
        let Ok(keep_u32) = c_uint::try_from(keep_fd) else {
            continue;
        };
        if keep_u32 > cursor {
            all_ok &= mark_range(cursor, keep_u32 - 1);
        }
        if keep_u32 == c_uint::MAX {
            exhausted = true;
        } else {
            cursor = cursor.max(keep_u32 + 1);
        }
    }
    if !exhausted {
        all_ok &= mark_range(cursor, c_uint::MAX);
    }

    if !all_ok {
        let upper = FALLBACK_MAX_FD.max(keep[1].saturating_add(1));
        for fd in 3..upper {
            if fd == exec_fd || Some(fd) == script_fd {
                continue;
            }
            // SAFETY: `fcntl(F_SETFD, FD_CLOEXEC)` is POSIX async-signal-safe
            // and safely returns `EBADF` on closed descriptors.
            let _ = unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) };
        }
    }
}

pub(super) fn linux_descriptor_command(
    image: &File,
    script: Option<&File>,
    argv0: &str,
    arguments: &[String],
    overlay: &std::collections::HashMap<String, String>,
    system_coreutils: bool,
    sandbox: Option<(
        crate::sandbox::linux_landlock::ChildSandbox,
        &std::path::Path,
    )>,
) -> ExecResult<Command> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let mut exec_argv = Vec::with_capacity(arguments.len() + 1);
    exec_argv.push(
        CString::new(argv0.as_bytes())
            .map_err(|_| ExecError::Spawn("approved argv0 contains an interior NUL".into()))?,
    );
    for arg in arguments {
        exec_argv
            .push(CString::new(arg.as_bytes()).map_err(|_| {
                ExecError::Spawn("structured argv contains an interior NUL".into())
            })?);
    }
    let mut environment = crate::env_sanitize::build_sanitized_env(overlay)?;
    if let Some((_, tmp)) = &sandbox {
        environment.insert("TMPDIR".into(), tmp.as_os_str().to_owned());
        environment.extend(
            crate::sandbox::SANDBOX_GIT_ENV
                .iter()
                .map(|(key, value)| (key.into(), value.into())),
        );
    }
    let mut env = Vec::with_capacity(environment.len());
    for (key, value) in environment {
        let mut item = key;
        item.push("=");
        item.push(value);
        env.push(CString::new(item.as_os_str().as_bytes()).map_err(|_| {
            ExecError::Spawn("execution environment contains an interior NUL".into())
        })?);
    }
    let exec_fd = image.as_raw_fd();
    let script_fd = script.map(AsRawFd::as_raw_fd);
    let proc_fd_path = if system_coreutils {
        use rustix::fs::{fstatfs, open, Mode, OFlags, PROC_SUPER_MAGIC};
        // Ubuntu uutils accepts argv0 for proc-fd launches, but checks it
        // against /proc/self/exe. Both must name the approved applet. fexecve
        // on glibc instead supplies /dev/fd/<n> in AT_EXECFN.
        let proc_root = open(
            "/proc",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?;
        if fstatfs(proc_root).map_err(std::io::Error::from)?.f_type != PROC_SUPER_MAGIC {
            return Err(ExecError::Spawn(
                "system coreutils launch requires procfs".into(),
            ));
        }
        Some(CString::new(format!("/proc/self/fd/{exec_fd}")).expect("numeric fd has no NUL"))
    } else {
        None
    };
    let argv = LinuxExecArray::new(exec_argv);
    let envp = LinuxExecArray::new(env);
    // `/bin/false` is never executed: a failing pre-exec callback aborts spawn,
    // and a successful exec replaces the child image from the retained fd.
    let mut command = Command::new("/bin/false");
    if let Some((child, _)) = sandbox {
        // SAFETY: registered before the exec callback below, so confinement is
        // in force for `execve`/`fexecve`. `apply_in_child` performs only raw
        // syscalls on parent-allocated data.
        unsafe {
            command.pre_exec(move || child.apply_in_child());
        }
    }
    // SAFETY: the exec pointers reference preallocated C strings retained by
    // argv/envp. The callback uses only syscalls, without allocating after fork.
    unsafe {
        command.pre_exec(move || {
            use nix::libc::{execve, fexecve};

            close_inherited_fds_cloexec(exec_fd, script_fd);
            if let Some(path) = &proc_fd_path {
                // A sealed copy cannot have elevated file privileges. Preserve
                // that property when launching the original system image.
                nix::sys::prctl::set_no_new_privs()
                    .map_err(|err| std::io::Error::from_raw_os_error(err as i32))?;
                execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
            } else {
                fexecve(exec_fd, argv.as_ptr(), envp.as_ptr());
            }
            Err(std::io::Error::last_os_error())
        });
    }
    Ok(command)
}

struct LinuxExecArray {
    _strings: Vec<CString>,
    pointers: Vec<*const std::ffi::c_char>,
}

// SAFETY: the pointers are only used to read the owned, immutable CString
// buffers. Moving or sharing the array cannot invalidate those buffers.
unsafe impl Send for LinuxExecArray {}
// SAFETY: shared access exposes only immutable C strings and pointers.
unsafe impl Sync for LinuxExecArray {}

impl LinuxExecArray {
    fn new(strings: Vec<CString>) -> Self {
        let pointers = strings
            .iter()
            .map(|string| string.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        Self {
            _strings: strings,
            pointers,
        }
    }

    fn as_ptr(&self) -> *const *const std::ffi::c_char {
        self.pointers.as_ptr()
    }
}
