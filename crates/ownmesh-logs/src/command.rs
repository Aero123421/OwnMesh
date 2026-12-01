//! Shell-less backend command runner with a deadline and output byte caps.
//!
//! Every log backend that shells out (`docker`, `journalctl`, `wevtutil`,
//! `log`) goes through [`run_bounded`], so no provider can hang the daemon or
//! buffer unbounded output. Arguments are passed as argv, never through a shell.

use crate::redact::sanitize_log_text;
use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

/// Wall-clock budget for one backend command.
pub(crate) const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest stdout or stderr accepted from one backend command (16 MiB).
pub(crate) const MAX_COMMAND_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Largest stderr excerpt embedded in an error that reaches clients.
const MAX_ERROR_EXCERPT_CHARS: usize = 512;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Bounds for one command run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl Limits {
    pub(crate) const DEFAULT: Self = Self {
        timeout: COMMAND_TIMEOUT,
        max_output_bytes: MAX_COMMAND_OUTPUT_BYTES,
    };
}

/// Captured output of a command that exited within its bounds.
#[derive(Debug)]
pub(crate) struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    /// Error text for a non-zero exit, with a sanitized, truncated stderr excerpt.
    pub(crate) fn failure_message(&self, label: &str) -> String {
        format!(
            "{label} failed ({}): {}",
            self.status,
            error_excerpt(&self.stderr)
        )
    }
}

/// Why a command produced no usable [`Output`].
#[derive(Debug)]
pub(crate) enum RunError {
    /// The program does not exist. Providers decide whether that means
    /// `Unavailable` (optional runtime) or `Backend` (expected system tool).
    NotFound,
    /// Spawn failure, deadline exceeded, or output over the byte cap.
    Failed(String),
}

/// Run `cmd` with stdin closed, killing it when it outlives `limits.timeout`
/// or writes more than `limits.max_output_bytes` to either stream.
pub(crate) fn run_bounded(mut cmd: Command, limits: Limits) -> Result<Output, RunError> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            RunError::NotFound
        } else {
            RunError::Failed(format!("spawn {program}: {e}"))
        }
    })?;
    let deadline = Instant::now() + limits.timeout;
    let mut stdout = Stream::spawn(child.stdout.take(), limits.max_output_bytes);
    let mut stderr = Stream::spawn(child.stderr.take(), limits.max_output_bytes);

    let status = loop {
        if let Err(e) = stdout.poll().and_then(|()| stderr.poll()) {
            kill(&mut child);
            return Err(RunError::Failed(format!("{program}: {e}")));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => {
                kill(&mut child);
                return Err(RunError::Failed(format!("wait {program}: {e}")));
            }
        }
        if Instant::now() >= deadline {
            kill(&mut child);
            return Err(timed_out(&program, limits.timeout));
        }
        thread::sleep(POLL_INTERVAL);
    };
    // A grandchild may still hold the pipes open after the child exits, so
    // collection is bounded by the same deadline instead of joining readers.
    let finish = |stream: Stream| {
        stream.finish(deadline).map_err(|e| match e {
            FinishError::TimedOut => timed_out(&program, limits.timeout),
            FinishError::Failed(msg) => RunError::Failed(format!("{program}: {msg}")),
        })
    };
    let stdout = finish(stdout)?;
    let stderr = finish(stderr)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn timed_out(program: &str, timeout: Duration) -> RunError {
    RunError::Failed(format!(
        "{program} timed out after {} ms",
        timeout.as_millis()
    ))
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Sanitized, length-capped excerpt of backend stderr for error messages.
pub(crate) fn error_excerpt(stderr: &[u8]) -> String {
    let text = sanitize_log_text(String::from_utf8_lossy(stderr).trim());
    let mut excerpt: String = text.chars().take(MAX_ERROR_EXCERPT_CHARS).collect();
    if excerpt.len() < text.len() {
        excerpt.push_str("...");
    }
    excerpt
}

type ReadResult = Result<Vec<u8>, String>;

struct Stream {
    rx: Receiver<ReadResult>,
    done: Option<Vec<u8>>,
}

enum FinishError {
    TimedOut,
    Failed(String),
}

impl Stream {
    fn spawn<R: Read + Send + 'static>(source: Option<R>, cap: usize) -> Self {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let result = source.map_or_else(|| Ok(Vec::new()), |r| read_capped(r, cap));
            let _ = tx.send(result);
        });
        Self { rx, done: None }
    }

    /// Surface an over-cap or read error as soon as the reader reports it.
    fn poll(&mut self) -> Result<(), String> {
        if self.done.is_none() {
            match self.rx.try_recv() {
                Ok(result) => self.done = Some(result?),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => {}
            }
        }
        Ok(())
    }

    fn finish(self, deadline: Instant) -> Result<Vec<u8>, FinishError> {
        if let Some(bytes) = self.done {
            return Ok(bytes);
        }
        match self
            .rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            Ok(result) => result.map_err(FinishError::Failed),
            Err(RecvTimeoutError::Timeout) => Err(FinishError::TimedOut),
            Err(RecvTimeoutError::Disconnected) => {
                Err(FinishError::Failed("output reader stopped".into()))
            }
        }
    }
}

fn read_capped(source: impl Read, cap: usize) -> ReadResult {
    let mut buf = Vec::new();
    source
        .take(u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read output: {e}"))?;
    if buf.len() > cap {
        return Err(format!("output exceeded {cap} bytes"));
    }
    Ok(buf)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        cmd
    }

    fn limits(timeout_ms: u64, cap: usize) -> Limits {
        Limits {
            timeout: Duration::from_millis(timeout_ms),
            max_output_bytes: cap,
        }
    }

    fn failed(result: Result<Output, RunError>) -> String {
        match result {
            Err(RunError::Failed(msg)) => msg,
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn captures_both_streams_and_status() {
        let out = run_bounded(sh("printf out; printf err >&2; exit 3"), Limits::DEFAULT).unwrap();
        assert_eq!(out.stdout, b"out");
        assert_eq!(out.stderr, b"err");
        assert_eq!(out.status.code(), Some(3));
        assert!(out.failure_message("tool").contains("err"));
    }

    #[test]
    fn missing_program_is_not_found() {
        let result = run_bounded(
            Command::new("/nonexistent/ownmesh-no-such-tool"),
            Limits::DEFAULT,
        );
        assert!(matches!(result, Err(RunError::NotFound)), "{result:?}");
    }

    #[test]
    fn deadline_kills_a_hung_command() {
        let started = Instant::now();
        let msg = failed(run_bounded(sh("exec sleep 30"), limits(200, 1024)));
        assert!(msg.contains("timed out"), "{msg}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// The child exits but a background grandchild keeps stdout open; the
    /// deadline must still bound collection.
    #[test]
    fn grandchild_holding_the_pipe_cannot_outlive_the_deadline() {
        let started = Instant::now();
        let msg = failed(run_bounded(sh("sleep 30 & echo hi"), limits(300, 1024)));
        assert!(msg.contains("timed out"), "{msg}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn output_over_the_cap_fails_promptly() {
        let started = Instant::now();
        let msg = failed(run_bounded(Command::new("yes"), limits(10_000, 4096)));
        assert!(msg.contains("exceeded 4096 bytes"), "{msg}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn output_exactly_at_the_cap_is_accepted() {
        let out = run_bounded(sh("printf 1234"), limits(5_000, 4)).unwrap();
        assert_eq!(out.stdout, b"1234");
    }

    #[test]
    fn error_excerpt_is_sanitized_and_truncated() {
        let noisy = format!("\x1b[31mtoken=abc123\x1b[0m {}", "x".repeat(2000));
        let excerpt = error_excerpt(noisy.as_bytes());
        assert!(excerpt.starts_with("token=[REDACTED]"), "{excerpt}");
        assert!(!excerpt.contains('\x1b'));
        assert!(excerpt.ends_with("..."));
        assert!(excerpt.chars().count() <= MAX_ERROR_EXCERPT_CHARS + 3);
    }
}
