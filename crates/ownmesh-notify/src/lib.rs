//! Fail-open, lock-screen-safe OS desktop notifications for pending approvals.
//!
//! The daemon announces an approval through [`NotifyHandle`], which never
//! blocks and never fails the caller. Content is a closed template (see
//! [`content`]): no command arguments, paths, or secrets can reach the screen.
//!
//! Backends: Linux D-Bus (`org.freedesktop.Notifications`), the bundled macOS
//! `OwnMeshNotifier.app` helper, and a Windows toast descriptor. Anything that
//! cannot notify degrades to [`NoopBackend`] and reports why.

#![forbid(unsafe_code)]

pub mod actor;
pub mod backend;
pub mod content;
#[cfg(target_os = "linux")]
pub mod linux_dbus;
pub mod macos_helper;
pub mod windows_toast;

pub use actor::{NotifyHandle, CHANNEL_CAPACITY};
pub use backend::{
    select_backend, DesktopNotifier, NoopBackend, NotificationHandle, NotifyError, NotifyFuture,
    NotifyStatus,
};
pub use content::{
    approval_click_url, validate_operation_id, ApprovalNotice, ContentError, NotificationContent,
    NOTIFICATION_TITLE,
};
