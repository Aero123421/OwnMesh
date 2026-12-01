//! Agent-side containment, wipe, and global-lockdown handling.
//!
//! The control plane ends a device session with one of four signals:
//!
//! | Signal                          | Meaning            | Agent action                        |
//! |---------------------------------|--------------------|-------------------------------------|
//! | WebSocket close `4403`          | device contained   | persist tombstone, exit 78          |
//! | HTTP `410 Gone` on connect      | device tombstoned  | persist tombstone, exit 78          |
//! | `control.wipe` frame            | wipe ordered       | persist tombstone, exit 78          |
//! | `control.revoke` frame          | device revoked     | persist tombstone, exit 78          |
//! | WebSocket close `4008`          | global lockdown    | persist `lockdown.flag`, stop remote|
//! | `control.lockdown` frame        | global lockdown    | persist `lockdown.flag`, stop remote|
//!
//! The frames may arrive out of band with `seq: 0` (even mid-handshake); such
//! a frame is honoured without advancing or persisting the replay cursor.
//!
//! None of these ever reconnects. Exit status 78 matches the systemd unit's
//! `RestartPreventExitStatus=78`. Both flags are written with
//! `ownmesh_persist::write_atomically` and bound to the device id, so a
//! restart (launchd `KeepAlive`, a manual start) keeps remote execution off
//! until the device is re-enrolled or an operator removes the flag. Local IPC
//! stays available for repair.

use ownmesh_domain::{DeviceId, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Process exit status after a wipe/containment (`EX_CONFIG`).
pub const EXIT_WIPED: u8 = 78;
/// WebSocket close code: this device is contained or wiped.
pub const CLOSE_DEVICE_CONTAINED: u16 = 4403;
/// WebSocket close code: global emergency lockdown is active.
pub const CLOSE_GLOBAL_LOCKDOWN: u16 = 4008;
/// HTTP status for a tombstoned device on the connect handshake.
pub const HTTP_GONE: u16 = 410;

const LOCKDOWN_FLAG: &str = "lockdown.flag";
const WIPE_TOMBSTONE: &str = "wiped.flag";

static WIPE_EXIT_REQUESTED: AtomicBool = AtomicBool::new(false);

/// What the containment requires of the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentExit {
    /// Remote execution halted; local IPC keeps running.
    Lockdown,
    /// The daemon must terminate with `exit_code` and never reconnect.
    Wiped {
        /// Process exit status (always [`EXIT_WIPED`]).
        exit_code: u8,
    },
}

/// A containment signal received from the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Signal {
    CloseContained,
    CloseLockdown,
    HttpGone,
    WipeFrame,
    RevokeFrame,
    LockdownFrame,
}

impl Signal {
    const ALL: [Self; 6] = [
        Self::CloseContained,
        Self::CloseLockdown,
        Self::HttpGone,
        Self::WipeFrame,
        Self::RevokeFrame,
        Self::LockdownFrame,
    ];

    /// Exact transport error text; [`Signal::from_error`] matches it verbatim,
    /// so no server-supplied text can forge a signal.
    pub(super) const fn error(self) -> &'static str {
        match self {
            Self::CloseContained => "OWNMESH_E_DEVICE_CONTAINED: WebSocket closed with 4403",
            Self::CloseLockdown => "OWNMESH_E_GLOBAL_LOCKDOWN: WebSocket closed with 4008",
            Self::HttpGone => "OWNMESH_E_DEVICE_GONE: connect returned HTTP 410",
            Self::WipeFrame => "OWNMESH_E_DEVICE_WIPED: control.wipe received",
            Self::RevokeFrame => "OWNMESH_E_DEVICE_REVOKED: control.revoke received",
            Self::LockdownFrame => "OWNMESH_E_GLOBAL_LOCKDOWN: control.lockdown received",
        }
    }

    pub(super) fn from_error(error: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|signal| signal.error() == error)
    }

    pub(super) const fn from_close_code(code: u16) -> Option<Self> {
        match code {
            CLOSE_DEVICE_CONTAINED => Some(Self::CloseContained),
            CLOSE_GLOBAL_LOCKDOWN => Some(Self::CloseLockdown),
            _ => None,
        }
    }

    pub(super) const fn from_http_status(status: u16) -> Option<Self> {
        if status == HTTP_GONE {
            Some(Self::HttpGone)
        } else {
            None
        }
    }

    pub(super) fn from_frame_type(message_type: &str) -> Option<Self> {
        match message_type {
            "control.wipe" => Some(Self::WipeFrame),
            "control.revoke" => Some(Self::RevokeFrame),
            "control.lockdown" => Some(Self::LockdownFrame),
            _ => None,
        }
    }

    const fn exit(self) -> ContainmentExit {
        match self {
            Self::CloseLockdown | Self::LockdownFrame => ContainmentExit::Lockdown,
            Self::CloseContained | Self::HttpGone | Self::WipeFrame | Self::RevokeFrame => {
                ContainmentExit::Wiped {
                    exit_code: EXIT_WIPED,
                }
            }
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct FlagRecord {
    device_id: String,
    signal: Signal,
    recorded_at: Timestamp,
    /// A wipe tombstone ordered local erasure (see `agent_wipe.rs`).
    #[serde(default)]
    erase: bool,
}

/// Persist the flag for `signal` and return the required exit. A wipe also
/// arms [`wipe_exit_requested`] for the process exit status; `erase` records
/// that a wipe tombstone ordered local erasure.
///
/// # Errors
///
/// Returns a message when the flag cannot be written durably. Callers must
/// still stop reconnecting: the error only loses restart persistence.
pub(super) fn enforce(
    state_dir: &Path,
    device_id: &DeviceId,
    signal: Signal,
    erase: bool,
) -> (ContainmentExit, Result<(), String>) {
    let exit = signal.exit();
    let file = match exit {
        ContainmentExit::Lockdown => LOCKDOWN_FLAG,
        ContainmentExit::Wiped { .. } => {
            request_wipe_exit();
            WIPE_TOMBSTONE
        }
    };
    let record = FlagRecord {
        device_id: device_id.as_str().to_owned(),
        signal,
        recorded_at: Timestamp::now(),
        erase,
    };
    let persisted = serde_json::to_vec(&record)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            std::fs::create_dir_all(state_dir).map_err(|error| error.to_string())?;
            ownmesh_persist::write_atomically(&state_dir.join(file), &bytes)
                .map_err(|error| format!("persist {file}: {error}"))
        });
    (exit, persisted)
}

/// Containment recorded by an earlier run for this device, if any. An
/// unreadable or malformed flag counts as present (fail closed).
pub(super) fn persisted(state_dir: &Path, device_id: &DeviceId) -> Option<ContainmentExit> {
    let bound = |file: &str| match std::fs::read(state_dir.join(file)) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|value| value.get("device_id")?.as_str().map(str::to_owned))
            .is_none_or(|recorded| recorded == device_id.as_str()),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    };
    if bound(WIPE_TOMBSTONE) {
        Some(ContainmentExit::Wiped {
            exit_code: EXIT_WIPED,
        })
    } else if bound(LOCKDOWN_FLAG) {
        Some(ContainmentExit::Lockdown)
    } else {
        None
    }
}

/// A persisted `wiped.flag`, read without knowing the enrolled device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WipedFlag {
    /// Recorded device id; `None` when unreadable or malformed (fail closed).
    pub(super) device_id: Option<String>,
    /// Local erasure is still owed.
    pub(super) erase: bool,
}

/// `wiped.flag` when present; an unreadable or malformed flag is still a
/// wipe (with an unknown device id).
pub(super) fn wiped_flag(state_dir: &Path) -> Option<WipedFlag> {
    let bytes = match std::fs::read(state_dir.join(WIPE_TOMBSTONE)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => Vec::new(),
    };
    let value = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
    Some(WipedFlag {
        device_id: value
            .get("device_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        erase: value.get("erase").and_then(Value::as_bool) == Some(true),
    })
}

/// Keep `wiped.flag` after an erasure pass, writing an unbound one (which
/// binds every device id, fail closed) if it vanished, and arm exit 78.
pub(super) fn ensure_wiped_flag(state_dir: &Path) -> Result<(), String> {
    request_wipe_exit();
    if wiped_flag(state_dir).is_some() {
        return Ok(());
    }
    let record =
        serde_json::json!({ "signal": Signal::WipeFrame, "recorded_at": Timestamp::now() });
    std::fs::create_dir_all(state_dir).map_err(|error| error.to_string())?;
    ownmesh_persist::write_atomically(
        &state_dir.join(WIPE_TOMBSTONE),
        record.to_string().as_bytes(),
    )
    .map_err(|error| format!("persist {WIPE_TOMBSTONE}: {error}"))
}

pub(super) fn request_wipe_exit() {
    WIPE_EXIT_REQUESTED.store(true, Ordering::SeqCst);
}

/// `true` once a wipe/containment signal asked the process to exit 78.
#[must_use]
pub fn wipe_exit_requested() -> bool {
    WIPE_EXIT_REQUESTED.load(Ordering::SeqCst)
}

/// Resolve when the Agent transport task ends with a wipe; never resolves for
/// a lockdown or a normal shutdown (local IPC keeps serving).
pub async fn wait_for_wipe(
    task: &mut Option<tokio::task::JoinHandle<Option<ContainmentExit>>>,
) -> ContainmentExit {
    if let Some(handle) = task.as_mut() {
        let outcome = handle.await;
        *task = None;
        if let Ok(Some(exit @ ContainmentExit::Wiped { .. })) = outcome {
            return exit;
        }
    }
    std::future::pending().await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> DeviceId {
        DeviceId::parse("dev_containment_test").unwrap()
    }

    #[test]
    fn close_4403_http_410_wipe_and_revoke_frames_exit_78_and_tombstone() {
        for signal in [
            Signal::from_close_code(4403).unwrap(),
            Signal::from_http_status(410).unwrap(),
            Signal::from_frame_type("control.wipe").unwrap(),
            Signal::from_frame_type("control.revoke").unwrap(),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (exit, persisted) = enforce(dir.path(), &device(), signal, false);
            persisted.unwrap();
            assert_eq!(exit, ContainmentExit::Wiped { exit_code: 78 });
            assert!(wipe_exit_requested());
            assert!(dir.path().join(WIPE_TOMBSTONE).is_file());
            assert_eq!(persisted_exit(dir.path()), Some(exit), "{signal:?}");
        }
    }

    #[test]
    fn close_4008_and_lockdown_frame_persist_lockdown_flag() {
        for signal in [
            Signal::from_close_code(4008).unwrap(),
            Signal::from_frame_type("control.lockdown").unwrap(),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (exit, persisted) = enforce(dir.path(), &device(), signal, false);
            persisted.unwrap();
            assert_eq!(exit, ContainmentExit::Lockdown);
            let flag: Value =
                serde_json::from_slice(&std::fs::read(dir.path().join(LOCKDOWN_FLAG)).unwrap())
                    .unwrap();
            assert_eq!(flag["device_id"], "dev_containment_test");
            assert!(!dir.path().join(WIPE_TOMBSTONE).exists());
            assert_eq!(persisted_exit(dir.path()), Some(ContainmentExit::Lockdown));
        }
    }

    #[test]
    fn other_codes_and_frames_are_not_containment() {
        for code in [1000, 1006, 1011, 4000, 4401, 4404] {
            assert_eq!(Signal::from_close_code(code), None, "{code}");
        }
        for status in [401, 403, 404, 429, 500] {
            assert_eq!(Signal::from_http_status(status), None, "{status}");
        }
        assert_eq!(Signal::from_frame_type("control.unknown"), None);
    }

    #[test]
    fn only_exact_sentinels_classify_transport_errors() {
        for signal in Signal::ALL {
            assert_eq!(Signal::from_error(signal.error()), Some(signal));
        }
        let forged = format!(
            "control plane closed the WebSocket (code=1000 reason={})",
            Signal::CloseContained.error()
        );
        assert_eq!(Signal::from_error(&forged), None);
        assert_eq!(Signal::from_error("WebSocket stream ended"), None);
    }

    #[test]
    fn flags_bind_to_the_device_and_fail_closed_when_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(persisted_exit(dir.path()), None);
        let other = DeviceId::parse("dev_reenrolled").unwrap();
        enforce(dir.path(), &other, Signal::LockdownFrame, false)
            .1
            .unwrap();
        assert_eq!(persisted_exit(dir.path()), None, "re-enrolled device id");
        std::fs::write(dir.path().join(LOCKDOWN_FLAG), b"{not json").unwrap();
        assert_eq!(persisted_exit(dir.path()), Some(ContainmentExit::Lockdown));
    }

    fn persisted_exit(dir: &Path) -> Option<ContainmentExit> {
        persisted(dir, &device())
    }

    #[tokio::test]
    async fn wait_for_wipe_resolves_only_for_wipe() {
        let mut wiped = Some(tokio::spawn(async {
            Some(ContainmentExit::Wiped { exit_code: 78 })
        }));
        assert_eq!(
            wait_for_wipe(&mut wiped).await,
            ContainmentExit::Wiped { exit_code: 78 }
        );
        assert!(wiped.is_none());
        let mut locked = Some(tokio::spawn(async { Some(ContainmentExit::Lockdown) }));
        let pending = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            wait_for_wipe(&mut locked),
        )
        .await;
        assert!(
            pending.is_err(),
            "lockdown keeps the daemon serving local IPC"
        );
    }
}
