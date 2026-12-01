//! Narrow SCM dispatcher facade for the fixed `OwnMeshDaemon` process.
//!
//! This is the only Windows-service `unsafe` surface used by `ownmeshd`.
//! The daemon itself remains `#![forbid(unsafe_code)]`; it supplies a safe
//! foreground callback and awaits [`wait_for_windows_daemon_service_stop`].

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use windows_sys::Win32::Foundation::ERROR_SERVICE_SPECIFIC_ERROR;
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

use crate::IpcResult;

/// Fixed service name bound into the privileged-broker trust policy.
pub const OWN_MESH_DAEMON_SERVICE_NAME: &str = "OwnMeshDaemon";

const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
const WAIT_HINT: Duration = Duration::from_secs(30);

static SERVICE_STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
// Wakes the daemon's shutdown wait; a permit is stored if no one waits yet.
static SERVICE_STOP_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

fn request_service_stop() {
    SERVICE_STOP_REQUESTED.store(true, Ordering::Release);
    SERVICE_STOP_NOTIFY
        .get_or_init(tokio::sync::Notify::new)
        .notify_one();
}
// Serialize status updates so a late control cannot overwrite STOPPED.
static REPORTER: Mutex<Option<ServiceReporter>> = Mutex::new(None);

struct ServiceReporter {
    handle: usize,
    state: u32,
    startup_failed: bool,
}

impl ServiceReporter {
    fn report(&mut self, status: SERVICE_STATUS) -> std::io::Result<()> {
        // SAFETY: the handle was registered for this service and the status lives through the call.
        if unsafe { SetServiceStatus(self.handle as SERVICE_STATUS_HANDLE, &status) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        self.state = status.dwCurrentState;
        Ok(())
    }
}
static SERVICE_RUNNER: OnceLock<fn() -> Result<(), i32>> = OnceLock::new();

/// Result of asking SCM to host the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsServiceDispatcherOutcome {
    /// SCM ran the fixed daemon service and its callback has returned.
    Dispatched,
    /// This is an interactive process, not an SCM-launched service.
    NotService,
}

/// Enter the fixed `OwnMeshDaemon` SCM dispatcher when launched by SCM.
///
/// An interactive process receives `NotService` and must perform its ordinary
/// foreground startup. The service image therefore has no arguments: the
/// same default executable invocation works in both contexts without a
/// mutable service command line.
pub fn run_ownmesh_daemon_service_dispatcher(
    runner: fn() -> Result<(), i32>,
) -> Result<WindowsServiceDispatcherOutcome, String> {
    SERVICE_RUNNER
        .set(runner)
        .map_err(|_| "Windows service dispatcher was initialized more than once".to_owned())?;
    SERVICE_STOP_REQUESTED.store(false, Ordering::Release);

    let mut name = wide(OWN_MESH_DAEMON_SERVICE_NAME);
    let mut table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: the terminated table and the UTF-16 name live until dispatch returns.
    if unsafe { StartServiceCtrlDispatcherW(table.as_mut_ptr()) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            return Ok(WindowsServiceDispatcherOutcome::NotService);
        }
        return Err(format!(
            "Windows SCM dispatcher rejected OwnMeshDaemon: {error}"
        ));
    }
    Ok(WindowsServiceDispatcherOutcome::Dispatched)
}

/// Whether the daemon should shut down after an SCM control or service startup failure.
#[must_use]
pub fn windows_daemon_service_stop_requested() -> bool {
    SERVICE_STOP_REQUESTED.load(Ordering::Acquire)
}

/// Resolve once an SCM stop/shutdown control or a startup failure requests
/// daemon shutdown, without polling.
pub async fn wait_for_windows_daemon_service_stop() {
    let notify = SERVICE_STOP_NOTIFY.get_or_init(tokio::sync::Notify::new);
    while !windows_daemon_service_stop_requested() {
        notify.notified().await;
    }
}

/// Called by the IPC server once the daemon's local endpoint is listening.
pub(crate) fn report_running() -> IpcResult<()> {
    let mut reporter = REPORTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(service) = reporter
        .as_mut()
        .filter(|s| s.state == SERVICE_START_PENDING && !s.startup_failed)
    {
        if let Err(err) = service.report(running_status()) {
            service.startup_failed = true;
            request_service_stop();
            return Err(err.into());
        }
    }
    Ok(())
}

pub(crate) fn report_bind_failure() {
    let mut reporter = REPORTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(service) = reporter
        .as_mut()
        .filter(|s| s.state == SERVICE_START_PENDING)
    {
        service.startup_failed = true;
        request_service_stop();
    }
}

unsafe extern "system" fn service_control(control: u32) {
    if matches!(control, SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN) {
        let mut reporter = REPORTER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(service) = reporter.as_mut().filter(|s| s.state == SERVICE_RUNNING) {
            request_service_stop();
            let _ = service.report(service_status(SERVICE_STOP_PENDING, 0, 1, WAIT_HINT));
        }
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name = wide(OWN_MESH_DAEMON_SERVICE_NAME);
    // SAFETY: the service name is terminated and service_control has SCM's callback ABI.
    let handle = unsafe { RegisterServiceCtrlHandlerW(name.as_ptr(), Some(service_control)) };
    if handle.is_null() {
        return;
    }
    let mut service = ServiceReporter {
        handle: handle as usize,
        state: SERVICE_START_PENDING,
        startup_failed: false,
    };
    if service
        .report(service_status(SERVICE_START_PENDING, 0, 1, WAIT_HINT))
        .is_err()
    {
        let _ = service.report(stopped_status(1));
        return;
    }
    *REPORTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(service);
    let exit = SERVICE_RUNNER
        .get()
        .copied()
        .map_or(1, |run| run().err().unwrap_or(0));
    let mut reporter = REPORTER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(mut service) = reporter.take() {
        let exit = if service.state == SERVICE_START_PENDING && exit == 0 {
            1
        } else {
            exit
        };
        let _ = service.report(stopped_status(exit));
    }
}

fn running_status() -> SERVICE_STATUS {
    service_status(
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        0,
        Duration::ZERO,
    )
}

fn stopped_status(exit: i32) -> SERVICE_STATUS {
    let mut status = service_status(SERVICE_STOPPED, 0, 0, Duration::ZERO);
    if exit != 0 {
        status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        status.dwServiceSpecificExitCode = u32::try_from(exit).unwrap_or(1);
    }
    status
}

fn service_status(
    state: u32,
    controls: u32,
    checkpoint: u32,
    wait_hint: Duration,
) -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint.as_millis().try_into().unwrap_or(u32::MAX),
    }
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_daemon_service_name_is_not_configurable() {
        assert_eq!(OWN_MESH_DAEMON_SERVICE_NAME, "OwnMeshDaemon");
        assert_eq!(wide(OWN_MESH_DAEMON_SERVICE_NAME).last(), Some(&0));
    }

    #[test]
    fn running_accepts_stop_and_shutdown_and_stopped_reports_application_exit() {
        assert_eq!(
            running_status().dwControlsAccepted,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        );
        assert_eq!(stopped_status(0).dwWin32ExitCode, 0);
        let failed = stopped_status(7);
        assert_eq!(failed.dwWin32ExitCode, ERROR_SERVICE_SPECIFIC_ERROR);
        assert_eq!(failed.dwServiceSpecificExitCode, 7);
    }

    #[test]
    fn stop_status_is_bounded_and_does_not_accept_new_controls() {
        let status = service_status(SERVICE_STOP_PENDING, 0, 1, WAIT_HINT);
        assert_eq!(status.dwControlsAccepted, 0);
        assert_eq!(status.dwWaitHint, 30_000);
    }
}
