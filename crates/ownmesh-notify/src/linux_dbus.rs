//! Linux backend: `org.freedesktop.Notifications` over the session D-Bus.
//!
//! Pure Rust (`zbus`), no `notify-send` subprocess. The session bus is
//! discovered from `DBUS_SESSION_BUS_ADDRESS` or `$XDG_RUNTIME_DIR/bus`; with
//! neither (headless, SSH, system service) the caller degrades to the no-op
//! backend. The connection is opened lazily on the first notification and
//! cached; connecting and every method call are bounded by [`DBUS_TIMEOUT`],
//! and any failure drops the cached connection so the next notification
//! reconnects (for example after a session-bus restart).

use crate::backend::{
    DesktopNotifier, NotificationHandle, NotifyError, NotifyFuture, NotifyStatus,
};
use crate::content::NotificationContent;
use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;
use tokio::sync::Mutex;
use zbus::zvariant::Value;

const DESTINATION: &str = "org.freedesktop.Notifications";
const OBJECT_PATH: &str = "/org/freedesktop/Notifications";
const APP_NAME: &str = "OwnMesh";
/// Server default expiry (`-1`): approvals stay visible until resolved.
const EXPIRE_DEFAULT: i32 = -1;
/// Upper bound for connecting to the session bus and for each method call.
pub const DBUS_TIMEOUT: Duration = Duration::from_secs(10);

/// Desktop notifications through the freedesktop notification service.
#[derive(Debug, Default)]
pub struct LinuxDbusBackend {
    connection: Mutex<Option<zbus::Connection>>,
}

impl LinuxDbusBackend {
    /// Use the session bus when one is advertised.
    ///
    /// # Errors
    ///
    /// Returns the reason when no session bus is discoverable.
    pub fn discover() -> Result<Self, String> {
        let advertised = std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
            .is_some_and(|v| !v.is_empty())
            || std::env::var_os("XDG_RUNTIME_DIR")
                .is_some_and(|dir| std::path::Path::new(&dir).join("bus").exists());
        if advertised {
            Ok(Self::default())
        } else {
            Err("no D-Bus session bus (headless or SSH session)".to_owned())
        }
    }

    /// Run `call` on the cached session connection, connecting first if needed.
    async fn call<T, F, Fut>(&self, call: F) -> Result<T, NotifyError>
    where
        F: FnOnce(zbus::Connection) -> Fut,
        Fut: Future<Output = Result<T, NotifyError>>,
    {
        with_cached_connection(&self.connection, connect_session, call).await
    }
}

async fn connect_session() -> Result<zbus::Connection, NotifyError> {
    zbus::connection::Builder::session()
        .map_err(|err| backend_error(&err))?
        .build()
        .await
        .map_err(|err| backend_error(&err))
}

/// Bound `future` by [`DBUS_TIMEOUT`].
async fn bounded<T>(
    what: &str,
    future: impl Future<Output = Result<T, NotifyError>>,
) -> Result<T, NotifyError> {
    tokio::time::timeout(DBUS_TIMEOUT, future)
        .await
        .map_err(|_| NotifyError::Backend(format!("D-Bus {what} timed out")))?
}

/// Reuse the connection in `slot` (or `connect` and cache one), then run
/// `call` on it. Both steps are bounded by [`DBUS_TIMEOUT`]; on any error or
/// timeout the slot is cleared so the next caller reconnects.
async fn with_cached_connection<C, T, Connect, ConnectFut, Call, CallFut>(
    slot: &Mutex<Option<C>>,
    connect: Connect,
    call: Call,
) -> Result<T, NotifyError>
where
    C: Clone,
    Connect: FnOnce() -> ConnectFut,
    ConnectFut: Future<Output = Result<C, NotifyError>>,
    Call: FnOnce(C) -> CallFut,
    CallFut: Future<Output = Result<T, NotifyError>>,
{
    let mut cached = slot.lock().await;
    let connection = if let Some(connection) = cached.as_ref() {
        connection.clone()
    } else {
        let connection = bounded("connect", connect()).await?;
        *cached = Some(connection.clone());
        connection
    };
    let result = bounded("call", call(connection)).await;
    if result.is_err() {
        *cached = None;
    }
    result
}

fn backend_error(err: &zbus::Error) -> NotifyError {
    NotifyError::Backend(err.to_string())
}

/// Escape the three characters body-markup servers interpret.
fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

impl DesktopNotifier for LinuxDbusBackend {
    fn status(&self) -> NotifyStatus {
        NotifyStatus::Available { backend: "dbus" }
    }

    fn show<'a>(
        &'a self,
        content: &'a NotificationContent,
    ) -> NotifyFuture<'a, NotificationHandle> {
        Box::pin(async move {
            let body = escape_markup(&content.body);
            let id: u32 = self
                .call(|connection| async move {
                    let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
                    hints.insert("urgency", Value::U8(1));
                    let actions: Vec<&str> = Vec::new();
                    let reply = connection
                        .call_method(
                            Some(DESTINATION),
                            OBJECT_PATH,
                            Some(DESTINATION),
                            "Notify",
                            &(
                                APP_NAME,
                                0_u32,
                                "",
                                content.title.as_str(),
                                body.as_str(),
                                actions,
                                hints,
                                EXPIRE_DEFAULT,
                            ),
                        )
                        .await
                        .map_err(|err| backend_error(&err))?;
                    reply
                        .body()
                        .deserialize()
                        .map_err(|err| backend_error(&err))
                })
                .await?;
            Ok(NotificationHandle::new(id.to_string()))
        })
    }

    fn dismiss<'a>(&'a self, handle: &'a NotificationHandle) -> NotifyFuture<'a, ()> {
        Box::pin(async move {
            let id: u32 = handle
                .as_str()
                .parse()
                .map_err(|_| NotifyError::Backend("foreign notification handle".into()))?;
            self.call(|connection| async move {
                connection
                    .call_method(
                        Some(DESTINATION),
                        OBJECT_PATH,
                        Some(DESTINATION),
                        "CloseNotification",
                        &(id,),
                    )
                    .await
                    .map(drop)
                    .map_err(|err| backend_error(&err))
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn markup_is_escaped() {
        assert_eq!(escape_markup("<b>a&b</b>"), "&lt;b&gt;a&amp;b&lt;/b&gt;");
    }

    /// Fake "connection": the connect attempt number it came from.
    fn connect_counting(connects: &AtomicU32) -> std::future::Ready<Result<u32, NotifyError>> {
        std::future::ready(Ok(connects.fetch_add(1, Ordering::SeqCst) + 1))
    }

    #[tokio::test(start_paused = true)]
    async fn hung_call_times_out_and_the_next_call_reconnects() {
        let slot = Mutex::new(None);
        let connects = AtomicU32::new(0);

        let ok = with_cached_connection(
            &slot,
            || connect_counting(&connects),
            |c| async move { Ok::<_, NotifyError>(c) },
        )
        .await;
        assert_eq!(ok.unwrap(), 1);
        let reused = with_cached_connection(
            &slot,
            || connect_counting(&connects),
            |c| async move { Ok::<_, NotifyError>(c) },
        )
        .await;
        assert_eq!(reused.unwrap(), 1, "healthy connection is reused");

        let hung = with_cached_connection(
            &slot,
            || connect_counting(&connects),
            |_| std::future::pending::<Result<u32, NotifyError>>(),
        )
        .await;
        assert!(matches!(hung, Err(NotifyError::Backend(ref m)) if m.contains("timed out")));
        assert!(
            slot.lock().await.is_none(),
            "timed-out connection is dropped"
        );

        let next = with_cached_connection(
            &slot,
            || connect_counting(&connects),
            |c| async move { Ok::<_, NotifyError>(c) },
        )
        .await;
        assert_eq!(next.unwrap(), 2, "a fresh connection is opened");
        assert_eq!(connects.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_call_and_hung_connect_clear_the_cache() {
        let slot = Mutex::new(Some(7_u32));
        let failed = with_cached_connection(
            &slot,
            || async { Ok(8) },
            |_| async { Err::<(), _>(NotifyError::Backend("bus restarted".into())) },
        )
        .await;
        assert!(failed.is_err());
        assert!(slot.lock().await.is_none());

        let hung = with_cached_connection(
            &slot,
            std::future::pending::<Result<u32, NotifyError>>,
            |_| async { Ok::<_, NotifyError>(()) },
        )
        .await;
        assert!(
            matches!(hung, Err(NotifyError::Backend(ref m)) if m.contains("connect timed out"))
        );
        assert!(slot.lock().await.is_none());
    }
}
