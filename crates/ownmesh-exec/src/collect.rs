use super::ExecResult;
use std::collections::VecDeque;
use std::process::ExitStatus;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Child;
use tokio::sync::watch;

async fn kill_child(child: &mut Child) -> Option<i32> {
    if let Some(pid) = child.id() {
        #[cfg(unix)]
        {
            // Keep the leader unreaped throughout the grace period so its PID
            // cannot be reused before we signal the group a second time.
            let _ = super::signal_child_process_group(pid, false);
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = super::signal_child_process_group(pid, true);
        }
        #[cfg(windows)]
        {
            use std::path::Path;
            use std::process::Stdio;
            let root = std::env::var_os("SystemRoot");
            let path = super::windows_system_taskkill_exe(root.as_deref().map(Path::new));
            let mut taskkill = tokio::process::Command::new(path);
            taskkill
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let _ = tokio::time::timeout(Duration::from_secs(3), taskkill.status()).await;
        }
    }
    let _ = child.start_kill();
    tokio::time::timeout(Duration::from_secs(3), child.wait())
        .await
        .ok()?
        .ok()?
        .code()
}

async fn wait_for_cancel(rx: Option<&mut watch::Receiver<bool>>) -> bool {
    // wait_for checks the current value, even if the sender closed the watch
    // after publishing cancellation. A closed false watch disables this branch.
    match rx {
        Some(rx) => rx.wait_for(|cancelled| *cancelled).await.is_ok(),
        None => std::future::pending().await,
    }
}

struct Output<P> {
    pipe: Option<P>,
    chunk: Vec<u8>,
    capture: Capture,
}

impl<P: AsyncRead + Unpin> Output<P> {
    fn new(pipe: Option<P>) -> Self {
        Self {
            pipe,
            chunk: vec![0; 32 * 1024],
            capture: Capture::default(),
        }
    }

    async fn read(&mut self) -> usize {
        let Some(pipe) = &mut self.pipe else {
            return std::future::pending().await;
        };
        match pipe.read(&mut self.chunk).await {
            Ok(0) | Err(_) => {
                self.pipe = None;
                0
            }
            Ok(n) => n,
        }
    }
}

#[derive(Default)]
struct Capture {
    head: Vec<u8>,
    tail: VecDeque<u8>,
}

impl Capture {
    fn append(&mut self, other: &mut Self, mut chunk: &[u8], limit: usize) -> bool {
        let head_cap = (limit / 3).min(64 * 1024);
        let head_left = head_cap - self.head.len() - other.head.len();
        let take = head_left.min(chunk.len());
        self.head.extend_from_slice(&chunk[..take]);
        chunk = &chunk[take..];
        if chunk.is_empty() {
            return false;
        }

        let tail_cap = limit - head_cap;
        let overflow = (self.tail.len() + other.tail.len() + chunk.len()).saturating_sub(tail_cap);
        // Let either stream borrow unused capacity, but not crowd the other
        // out of its half of the rolling tail when both keep producing output.
        let steal = overflow.min(other.tail.len().saturating_sub(tail_cap / 2));
        other.tail.drain(..steal);
        let discard = overflow - steal;
        let evict = discard.min(self.tail.len());
        self.tail.drain(..evict);
        self.tail.extend(&chunk[discard - evict..]);
        overflow > 0
    }

    fn finish(mut self) -> Vec<u8> {
        self.head.extend(self.tail);
        self.head
    }
}

enum Progress {
    Input,
    Stdout(usize),
    Stderr(usize),
    Exited(std::io::Result<ExitStatus>),
}

enum End {
    Exited(ExitStatus),
    TimedOut,
    Cancelled,
}

pub(super) async fn collect_bounded_output(
    child: &mut Child,
    input: Option<&str>,
    max_output_bytes: usize,
    timeout: Option<Duration>,
    mut cancel: Option<watch::Receiver<bool>>,
) -> ExecResult<(Option<i32>, Vec<u8>, Vec<u8>, bool, bool, bool)> {
    let mut stdout = Output::new(child.stdout.take());
    let mut stderr = Output::new(child.stderr.take());
    let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
    let mut truncated = false;
    let end = {
        // Drop stdin immediately when no input is supplied. Keep the write
        // future across select iterations so partial writes are not retried.
        let stdin = child.stdin.take().zip(input);
        let mut writing = stdin.is_some();
        let mut write = std::pin::pin!(async move {
            if let Some((mut pipe, input)) = stdin {
                let _ = pipe.write_all(input.as_bytes()).await;
            }
        });
        loop {
            let drained = stdout.pipe.is_none() && stderr.pipe.is_none();
            let progress = tokio::select! {
                biased;
                cancelled = wait_for_cancel(cancel.as_mut()), if cancel.is_some() => {
                    if cancelled {
                        break End::Cancelled;
                    }
                    cancel = None;
                    continue;
                }
                () = async {
                    if let Some(deadline) = deadline {
                        tokio::time::sleep_until(deadline).await;
                    }
                }, if deadline.is_some() => break End::TimedOut,
                // Keep I/O fair even while one stream is continuously readable.
                progress = async {
                    tokio::select! {
                        () = &mut write, if writing => Progress::Input,
                        n = stdout.read() => Progress::Stdout(n),
                        n = stderr.read() => Progress::Stderr(n),
                        // Preserve process-group ownership while descendants hold the pipes.
                        status = child.wait(), if drained => Progress::Exited(status),
                    }
                } => progress,
            };
            match progress {
                Progress::Input => writing = false,
                Progress::Stdout(n) => {
                    truncated |= stdout.capture.append(
                        &mut stderr.capture,
                        &stdout.chunk[..n],
                        max_output_bytes,
                    );
                }
                Progress::Stderr(n) => {
                    truncated |= stderr.capture.append(
                        &mut stdout.capture,
                        &stderr.chunk[..n],
                        max_output_bytes,
                    );
                }
                Progress::Exited(status) => break End::Exited(status?),
            }
        }
    };
    drop(stdout.pipe);
    drop(stderr.pipe);
    let exit_code = match end {
        End::Exited(status) => status.code(),
        End::TimedOut | End::Cancelled => kill_child(child).await,
    };
    Ok((
        exit_code,
        stdout.capture.finish(),
        stderr.capture.finish(),
        truncated,
        matches!(end, End::TimedOut),
        matches!(end, End::Cancelled),
    ))
}
