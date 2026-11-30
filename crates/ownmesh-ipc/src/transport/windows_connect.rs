use std::io;
use std::time::Duration;

use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use tokio::time::{sleep, Instant};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;

use crate::{IpcError, IpcResult};

pub(super) async fn open_pipe(name: &str) -> IpcResult<NamedPipeClient> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let error = match ClientOptions::new().open(name) {
            Ok(client) => return Ok(client),
            Err(error) => error,
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(disconnected(name, &error));
        }
        match error
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok())
        {
            Some(ERROR_PIPE_BUSY) => {
                // WaitNamedPipeW is synchronous. It waits for an instance of an
                // existing pipe, but returns immediately if the service is gone.
                let wide = name
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect::<Vec<_>>();
                let millis = u32::try_from(remaining.as_millis())
                    .unwrap_or(u32::MAX)
                    .max(1);
                let result = tokio::task::spawn_blocking(move || {
                    // SAFETY: wide is a NUL-terminated UTF-16 string live across this call.
                    if unsafe { WaitNamedPipeW(wide.as_ptr(), millis) } == 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                })
                .await
                .map_err(|err| IpcError::Disconnected(format!("named pipe wait failed: {err}")))?;
                if let Err(error) = result {
                    match error
                        .raw_os_error()
                        .and_then(|code| u32::try_from(code).ok())
                    {
                        Some(ERROR_FILE_NOT_FOUND) => {
                            sleep(remaining.min(Duration::from_millis(25))).await;
                        }
                        _ => return Err(disconnected(name, &error)),
                    }
                }
            }
            // Preserve a short startup grace period when there is no pipe yet.
            Some(ERROR_FILE_NOT_FOUND) => sleep(remaining.min(Duration::from_millis(25))).await,
            _ => return Err(disconnected(name, &error)),
        }
    }
}

fn disconnected(name: &str, error: &io::Error) -> IpcError {
    IpcError::Disconnected(format!("failed to open named pipe {name}: {error}"))
}
