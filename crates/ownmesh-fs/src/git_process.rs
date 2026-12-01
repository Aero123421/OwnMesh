//! Bounded capture and process supervision for the read-only Git commands.

use crate::{FsError, FsResult};
use std::ffi::OsStr;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(windows)]
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub(super) const GIT_STDOUT_HARD_CAP: usize = 2 * 1024 * 1024;
const GIT_STDERR_HARD_CAP: usize = 64 * 1024;
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

fn git_command(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd);
    for (key, _) in std::env::vars_os() {
        if key
            .as_encoded_bytes()
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"GIT_"))
        {
            cmd.env_remove(key);
        }
    }
    // Git for Windows recognizes /dev/null in config paths as well.
    cmd.args([
        "--no-pager",
        "-c",
        "core.attributesFile=/dev/null",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "diff.external=",
        "-c",
        "core.pager=cat",
    ])
    .env("GIT_OPTIONAL_LOCKS", "0")
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("GIT_CONFIG_NOSYSTEM", "1")
    .env("GIT_CONFIG_GLOBAL", "/dev/null")
    .env("GIT_CONFIG_SYSTEM", "/dev/null")
    .env("GIT_PROTOCOL_FROM_USER", "0")
    .env("GIT_NO_LAZY_FETCH", "1")
    .env("GIT_ALLOW_PROTOCOL", "");
    cmd
}

/// Run Git in `cwd`. `ceiling` (the enforced workspace's parent) stops
/// repository discovery from climbing out of the workspace.
pub(super) fn run_git_capped(
    cwd: &Path,
    ceiling: Option<&Path>,
    args: &[impl AsRef<OsStr>],
    max_stdout: usize,
) -> FsResult<(Vec<u8>, bool)> {
    let mut cmd = git_command(cwd);
    if let Some(ceiling) = ceiling {
        cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
    }
    run_capture(cmd.args(args), cwd, max_stdout)
}

/// True for repository config that makes Git run a program (`filter.*`
/// clean/smudge/process, textconv and external diff drivers, fsmonitor, hooks,
/// SSH, credential helpers, `gpg.*` signing programs and the
/// `log.showSignature` that invokes them) or load config Git would read from
/// elsewhere (`include`, `includeIf`), where these keys could hide.
fn is_unsafe_repo_config_key(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let (section, rest) = name.split_once('.').unwrap_or((name.as_str(), ""));
    // `section.subsection.key`: the subsection may itself contain dots.
    let (subsection, key) = rest
        .rsplit_once('.')
        .map_or((None, rest), |(sub, key)| (Some(sub), key));
    match section {
        "filter" | "include" | "includeif" | "gpg" => true,
        "log" => key == "showsignature",
        "core" => matches!(key, "fsmonitor" | "sshcommand" | "hookspath"),
        "diff" => match subsection {
            None => key == "external",
            Some(_) => matches!(key, "textconv" | "command"),
        },
        "credential" => key == "helper",
        _ => false,
    }
}

/// Refuse a repository whose own config (`<common>/config`,
/// `<git-dir>/config.worktree`, or a linked worktree's `<git-dir>/config`)
/// sets an [`is_unsafe_repo_config_key`] key. `-c` overrides cannot neutralize
/// arbitrarily named filter or diff drivers, so the check fails closed before
/// any Git command that could reach them runs. `git config --file` lists the
/// file without following includes, so an `include` is reported, not loaded.
/// A symlinked config file is refused: Git would follow it to a file this
/// check did not choose, and its target can be swapped after inspection.
pub(super) fn reject_unsafe_repo_config(git_dir: &Path, common_dir: &Path) -> FsResult<()> {
    let mut files = vec![common_dir.join("config"), git_dir.join("config.worktree")];
    if git_dir != common_dir {
        files.push(git_dir.join("config"));
    }
    for file in files {
        match std::fs::symlink_metadata(&file) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(FsError::UnsafeGitConfig(format!(
                    "(symlinked config file {})",
                    file.display()
                )));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(FsError::Io {
                    path: Some(file),
                    source,
                })
            }
        }
        let mut cmd = git_command(common_dir);
        cmd.args([
            "config",
            "--no-includes",
            "--null",
            "--name-only",
            "--list",
            "--file",
        ])
        .arg(&file);
        let (names, truncated) = run_capture(&mut cmd, common_dir, 256 * 1024)?;
        if truncated {
            return Err(FsError::UnsafeGitConfig(
                "(config exceeds the inspection limit)".into(),
            ));
        }
        if let Some(name) = names
            .split(|&byte| byte == 0)
            .map(String::from_utf8_lossy)
            .find(|name| is_unsafe_repo_config_key(name))
        {
            return Err(FsError::UnsafeGitConfig(name.into_owned()));
        }
    }
    Ok(())
}

pub(super) fn run_git_in_context(
    cwd: &Path,
    common_dir: &Path,
    args: &[impl AsRef<OsStr>],
    max_stdout: usize,
) -> FsResult<(Vec<u8>, bool)> {
    run_capture(
        git_command(cwd)
            .env("GIT_COMMON_DIR", common_dir)
            .args(args),
        cwd,
        max_stdout,
    )
}

fn run_capture(cmd: &mut Command, cwd: &Path, max_stdout: usize) -> FsResult<(Vec<u8>, bool)> {
    capture(cmd, max_stdout.clamp(1, GIT_STDOUT_HARD_CAP), GIT_TIMEOUT).map_err(|source| {
        FsError::Io {
            path: Some(cwd.to_path_buf()),
            source,
        }
    })
}

fn capture(cmd: &mut Command, max_stdout: usize, timeout: Duration) -> io::Result<(Vec<u8>, bool)> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now() + timeout;
    match read_pipes(&mut child, max_stdout, deadline) {
        Ok(Pipes::Capped(stdout)) => {
            kill_git_child(&mut child);
            Ok((stdout, true))
        }
        Ok(Pipes::Complete { stdout, stderr }) => match wait_until(&mut child, deadline) {
            Ok(status) if status.success() => Ok((stdout, false)),
            Ok(status) => Err(io::Error::other(format!(
                "git failed ({status}): {}",
                String::from_utf8_lossy(&stderr).trim()
            ))),
            Err(err) => {
                kill_git_child(&mut child);
                Err(err)
            }
        },
        Err(err) => {
            kill_git_child(&mut child);
            Err(err)
        }
    }
}

enum Pipes {
    Complete { stdout: Vec<u8>, stderr: Vec<u8> },
    Capped(Vec<u8>),
}

#[cfg(unix)]
fn read_pipes(child: &mut Child, max_stdout: usize, deadline: Instant) -> io::Result<Pipes> {
    use std::os::fd::AsRawFd;
    let mut out = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("git stdout pipe missing"))?;
    let mut err = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("git stderr pipe missing"))?;
    let mut fds = [
        libc::pollfd {
            fd: out.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: err.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    while fds.iter().any(|fd| fd.fd >= 0) {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(timeout_error());
        }
        let millis = libc::c_int::try_from(left.as_millis())
            .unwrap_or(libc::c_int::MAX)
            .max(1);
        // SAFETY: the two initialized pollfds and both pipe handles are live.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, millis) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if fds[0].revents != 0 {
            if !read_chunk(&mut out, &mut stdout, max_stdout)? {
                fds[0].fd = -1;
            } else if stdout.len() == max_stdout {
                return Ok(Pipes::Capped(stdout));
            }
        }
        if fds[1].revents != 0 {
            if !read_chunk(&mut err, &mut stderr, GIT_STDERR_HARD_CAP)? {
                fds[1].fd = -1;
            } else if stderr.len() == GIT_STDERR_HARD_CAP {
                return Err(io::Error::other("git stderr exceeded the capture ceiling"));
            }
        }
    }
    Ok(Pipes::Complete { stdout, stderr })
}

#[cfg(windows)]
fn read_pipes(child: &mut Child, max_stdout: usize, deadline: Instant) -> io::Result<Pipes> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("git stdout pipe missing"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("git stderr pipe missing"))?;
    let (tx, rx) = mpsc::channel();
    let out = tx.clone();
    thread::Builder::new().spawn(move || {
        let _ = out.send((true, read_capped(stdout, max_stdout)));
    })?;
    thread::Builder::new().spawn(move || {
        let _ = tx.send((false, read_capped(stderr, GIT_STDERR_HARD_CAP)));
    })?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for _ in 0..2 {
        let (is_stdout, capture) = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|err| match err {
                mpsc::RecvTimeoutError::Timeout => timeout_error(),
                mpsc::RecvTimeoutError::Disconnected => {
                    io::Error::other("git pipe reader disconnected")
                }
            })?;
        let (bytes, truncated) = capture?;
        if is_stdout {
            if truncated {
                // The pipe was closed by the reader; terminate the process
                // group now, without waiting for stderr or Git's exit status.
                return Ok(Pipes::Capped(bytes));
            }
            stdout = bytes;
        } else if truncated {
            return Err(io::Error::other("git stderr exceeded the capture ceiling"));
        } else {
            stderr = bytes;
        }
    }
    Ok(Pipes::Complete { stdout, stderr })
}

fn timeout_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "git exceeded its wall-clock capture timeout",
    )
}

fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(timeout_error());
        }
        thread::sleep(left.min(Duration::from_millis(5)));
    }
}

fn read_chunk(pipe: &mut impl Read, buf: &mut Vec<u8>, cap: usize) -> io::Result<bool> {
    let mut tmp = [0_u8; 8192];
    let want = (cap - buf.len()).min(tmp.len());
    loop {
        match pipe.read(&mut tmp[..want]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                return Ok(true);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
}

#[cfg(windows)]
fn read_capped(mut pipe: impl Read, max_bytes: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        if !read_chunk(&mut pipe, &mut buf, max_bytes)? {
            return Ok((buf, false));
        }
    }
    // Do not drain or probe for EOF. Hitting the budget is conservatively
    // treated as truncation, including a stream of exactly max_bytes.
    drop(pipe);
    Ok((buf, true))
}

fn kill_git_child(child: &mut Child) {
    #[cfg(unix)]
    if let Ok(pgid) = libc::pid_t::try_from(child.id()) {
        // SAFETY: process_group(0) created this group, and its leader has not
        // been reaped. The PID cannot yet have been reused.
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }
    let _ = child.kill();
    let _ = wait_until(child, Instant::now() + Duration::from_secs(1));
}

#[cfg(test)]
mod config_tests {
    use super::is_unsafe_repo_config_key;

    #[test]
    fn program_running_and_include_keys_are_unsafe() {
        for key in [
            "filter.pwn.clean",
            "filter.pwn.smudge",
            "filter.pwn.process",
            "filter.pwn.required",
            "filter.lfs.clean",
            "include.path",
            "includeIf.gitdir:/x/.path",
            "includeif.onbranch:main.path",
            "core.fsmonitor",
            "core.sshCommand",
            "core.hooksPath",
            "diff.external",
            "diff.pwn.textconv",
            "diff.pwn.command",
            "diff.my.dotted.driver.textconv",
            "credential.helper",
            "credential.https://example.com.helper",
            "gpg.program",
            "gpg.openpgp.program",
            "gpg.ssh.program",
            "gpg.x509.program",
            "gpg.ssh.defaultKeyCommand",
            "gpg.format",
            "log.showSignature",
            "log.showsignature",
        ] {
            assert!(is_unsafe_repo_config_key(key), "{key}");
        }
        for key in [
            "core.bare",
            "core.repositoryformatversion",
            "core.filemode",
            "remote.origin.url",
            "branch.main.merge",
            "user.name",
            "diff.renames",
            "diff.algorithm",
            "credential.username",
            "filterx.a.b",
            "log.decorate",
            "log.date",
            "gpgx.program",
        ] {
            assert!(!is_unsafe_repo_config_key(key), "{key}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn cap_kills_a_process_group_even_if_a_child_holds_the_pipes() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 15 & printf 1234; wait"]);
        assert_eq!(
            capture(&mut cmd, 4, Duration::from_secs(3)).unwrap(),
            (b"1234".to_vec(), true)
        );
    }

    #[test]
    fn closed_pipes_do_not_bypass_the_timeout() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "exec >&- 2>&-; exec sleep 15"]);
        assert_eq!(
            capture(&mut cmd, 4, Duration::from_millis(100))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }
}
