//! Linux backend: `org.freedesktop.Notifications` over the session D-Bus.
//!
//! Pure Rust (`zbus`), no `notify-send` subprocess. The session bus is
//! discovered from `DBUS_SESSION_BUS_ADDRESS` or `$XDG_RUNTIME_DIR/bus`; with
//! neither (headless, SSH, system service) the caller degrades to the no-op
//! backend. The connection itself is opened lazily on the first notification.

use crate::backend::{
    DesktopNotifier, NotificationHandle, NotifyError, NotifyFuture, NotifyStatus,
};
use crate::content::NotificationContent;
use std::collections::HashMap;
use tokio::sync::OnceCell;
use zbus::zvariant::Value;

const DESTINATION: &str = "org.freedesktop.Notifications";
const OBJECT_PATH: &str = "/org/freedesktop/Notifications";
const APP_NAME: &str = "OwnMesh";
/// Server default expiry (`-1`): approvals stay visible until resolved.
const EXPIRE_DEFAULT: i32 = -1;

/// Desktop notifications through the freedesktop notification service.
#[derive(Debug, Default)]
pub struct LinuxDbusBackend {
    connection: OnceCell<zbus::Connection>,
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

    async fn connection(&self) -> Result<&zbus::Connection, NotifyError> {
        self.connection
            .get_or_try_init(|| async {
                zbus::connection::Builder::session()
                    .map_err(|err| backend_error(&err))?
                    .build()
                    .await
                    .map_err(|err| backend_error(&err))
            })
            .await
    }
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
            let connection = self.connection().await?;
            let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
            hints.insert("urgency", Value::U8(1));
            let actions: Vec<&str> = Vec::new();
            let body = escape_markup(&content.body);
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
            let id: u32 = reply
                .body()
                .deserialize()
                .map_err(|err| backend_error(&err))?;
            Ok(NotificationHandle::new(id.to_string()))
        })
    }

    fn dismiss<'a>(&'a self, handle: &'a NotificationHandle) -> NotifyFuture<'a, ()> {
        Box::pin(async move {
            let id: u32 = handle
                .as_str()
                .parse()
                .map_err(|_| NotifyError::Backend("foreign notification handle".into()))?;
            let connection = self.connection().await?;
            connection
                .call_method(
                    Some(DESTINATION),
                    OBJECT_PATH,
                    Some(DESTINATION),
                    "CloseNotification",
                    &(id,),
                )
                .await
                .map_err(|err| backend_error(&err))?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_is_escaped() {
        assert_eq!(escape_markup("<b>a&b</b>"), "&lt;b&gt;a&amp;b&lt;/b&gt;");
    }
}
