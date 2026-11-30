//! Desktop notification backends and honest availability reporting.

use crate::content::NotificationContent;
use std::future::Future;
use std::pin::Pin;

/// Boxed future returned by [`DesktopNotifier`] methods (object-safe async).
pub type NotifyFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, NotifyError>> + Send + 'a>>;

/// Whether desktop notifications can actually be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyStatus {
    /// A backend is active.
    Available {
        /// Mechanism name (`dbus`, `macos-helper`).
        backend: &'static str,
    },
    /// Nothing will be shown, and why.
    Unavailable {
        /// Human reason (disabled, headless, helper missing, ...).
        reason: String,
    },
}

impl NotifyStatus {
    /// True when notifications can be shown.
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

/// Backend-assigned identifier used to dismiss a shown notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationHandle(String);

impl NotificationHandle {
    /// Wrap a backend identifier.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The backend identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Backend failures. Always non-fatal to the caller (fail-open).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotifyError {
    /// The backend is not usable on this host.
    #[error("desktop notifications unavailable: {0}")]
    Unavailable(String),
    /// The backend refused or failed the request.
    #[error("desktop notification failed: {0}")]
    Backend(String),
}

/// A platform notification mechanism.
pub trait DesktopNotifier: Send + Sync {
    /// Honest availability of this backend.
    fn status(&self) -> NotifyStatus;

    /// Show `content`, returning a handle for later dismissal.
    fn show<'a>(&'a self, content: &'a NotificationContent)
        -> NotifyFuture<'a, NotificationHandle>;

    /// Dismiss a previously shown notification.
    fn dismiss<'a>(&'a self, handle: &'a NotificationHandle) -> NotifyFuture<'a, ()>;
}

/// Backend that shows nothing and says why.
#[derive(Debug, Clone)]
pub struct NoopBackend {
    reason: String,
}

impl NoopBackend {
    /// A no-op backend reporting `reason` as its unavailability.
    #[must_use]
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

impl DesktopNotifier for NoopBackend {
    fn status(&self) -> NotifyStatus {
        NotifyStatus::Unavailable {
            reason: self.reason.clone(),
        }
    }

    fn show<'a>(&'a self, _: &'a NotificationContent) -> NotifyFuture<'a, NotificationHandle> {
        Box::pin(async move { Err(NotifyError::Unavailable(self.reason.clone())) })
    }

    fn dismiss<'a>(&'a self, _: &'a NotificationHandle) -> NotifyFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Pick the best backend for this host, degrading to [`NoopBackend`].
#[must_use]
pub fn select_backend() -> Box<dyn DesktopNotifier> {
    #[cfg(target_os = "linux")]
    {
        crate::linux_dbus::LinuxDbusBackend::discover().map_or_else(
            |reason| Box::new(NoopBackend::new(reason)) as Box<dyn DesktopNotifier>,
            |backend| Box::new(backend) as Box<dyn DesktopNotifier>,
        )
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos_helper::MacOsHelperBackend::discover().map_or_else(
            |reason| Box::new(NoopBackend::new(reason)) as Box<dyn DesktopNotifier>,
            |backend| Box::new(backend) as Box<dyn DesktopNotifier>,
        )
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(NoopBackend::new(crate::windows_toast::DISPATCH_UNAVAILABLE))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Box::new(NoopBackend::new(
            "no desktop notification backend for this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn noop_reports_its_reason_and_never_shows() {
        let backend = NoopBackend::new("headless");
        assert_eq!(
            backend.status(),
            NotifyStatus::Unavailable {
                reason: "headless".into()
            }
        );
        let content = NotificationContent {
            tag: "op_1".into(),
            title: "t".into(),
            body: "b".into(),
            click_url: None,
        };
        assert!(matches!(
            backend.show(&content).await,
            Err(NotifyError::Unavailable(_))
        ));
        assert!(backend.dismiss(&NotificationHandle::new("1")).await.is_ok());
    }
}
