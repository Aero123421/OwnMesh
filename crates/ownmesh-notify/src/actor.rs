//! Bounded, fail-open notification actor.
//!
//! The daemon's approval path calls [`NotifyHandle`] methods, which only
//! `try_send` into a bounded channel: a slow, hung, or absent desktop
//! notification service can never block or fail an approval. The actor owns
//! the backend, deduplicates by operation id, dismisses resolved operations,
//! and sweeps expired ones on a timer.

use crate::backend::{DesktopNotifier, NotificationHandle, NotifyStatus};
use crate::content::ApprovalNotice;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// Commands queued at most this deep; extra commands are dropped.
pub const CHANNEL_CAPACITY: usize = 32;
/// Live notifications tracked at most; extra notices are not shown.
const MAX_TRACKED: usize = 256;
/// A notice without an expiry is dismissed after this long, and is the first
/// evicted when the table is full, so such entries can never pin it (#404 P1).
const UNDATED_MAX_AGE_SECS: i64 = 24 * 60 * 60;
const EXPIRY_SWEEP: Duration = Duration::from_secs(15);

#[derive(Debug)]
enum Command {
    Show(ApprovalNotice),
    Resolved(String),
}

/// Cheap, cloneable, never-blocking front door to the actor.
#[derive(Debug, Clone)]
pub struct NotifyHandle {
    tx: Option<mpsc::Sender<Command>>,
    status: NotifyStatus,
}

impl NotifyHandle {
    /// Spawn the actor for `backend` on the current Tokio runtime.
    ///
    /// An unavailable backend spawns nothing: the handle drops every command.
    ///
    /// # Panics
    ///
    /// Panics when called outside a Tokio runtime with an available backend.
    #[must_use]
    pub fn spawn(backend: Box<dyn DesktopNotifier>) -> Self {
        let status = backend.status();
        if !status.is_available() {
            return Self { tx: None, status };
        }
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let actor = NotifyActor {
            backend,
            rx,
            shown: HashMap::new(),
        };
        tokio::spawn(actor.run());
        Self {
            tx: Some(tx),
            status,
        }
    }

    /// A handle that never notifies, reporting `reason`.
    #[must_use]
    pub fn disabled(reason: impl Into<String>) -> Self {
        Self {
            tx: None,
            status: NotifyStatus::Unavailable {
                reason: reason.into(),
            },
        }
    }

    /// Availability reported by the selected backend.
    #[must_use]
    pub const fn status(&self) -> &NotifyStatus {
        &self.status
    }

    /// Announce a pending approval. Returns `false` when dropped (fail-open).
    #[must_use = "`false` means the notice was dropped"]
    pub fn notify_pending(&self, notice: ApprovalNotice) -> bool {
        self.send(Command::Show(notice))
    }

    /// Dismiss the notification for a resolved operation. Fail-open.
    #[must_use = "`false` means the dismissal was dropped"]
    pub fn notify_resolved(&self, operation_id: &str) -> bool {
        self.send(Command::Resolved(operation_id.to_owned()))
    }

    fn send(&self, command: Command) -> bool {
        match &self.tx {
            Some(tx) => match tx.try_send(command) {
                Ok(()) => true,
                Err(err) => {
                    tracing::debug!(error = %err, "desktop notification dropped (fail-open)");
                    false
                }
            },
            None => false,
        }
    }
}

struct Shown {
    handle: NotificationHandle,
    /// The notice's own expiry, or `shown + UNDATED_MAX_AGE_SECS`.
    expires_at_unix: i64,
    /// Whether the expiry is synthetic (the notice carried none).
    undated: bool,
}

struct NotifyActor {
    backend: Box<dyn DesktopNotifier>,
    rx: mpsc::Receiver<Command>,
    shown: HashMap<String, Shown>,
}

impl NotifyActor {
    async fn run(mut self) {
        let mut sweep = tokio::time::interval(EXPIRY_SWEEP);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                command = self.rx.recv() => match command {
                    Some(Command::Show(notice)) => self.show(notice).await,
                    Some(Command::Resolved(operation_id)) => self.dismiss(&operation_id).await,
                    None => break,
                },
                _ = sweep.tick() => self.sweep_expired(unix_now()).await,
            }
        }
    }

    async fn show(&mut self, notice: ApprovalNotice) {
        self.show_at(notice, unix_now()).await;
    }

    async fn show_at(&mut self, notice: ApprovalNotice, now: i64) {
        if self.shown.contains_key(&notice.operation_id) {
            return;
        }
        if self.shown.len() >= MAX_TRACKED && !self.evict_oldest_undated().await {
            return;
        }
        // A failed show is not recorded, so a later notice for the same
        // operation can still be shown (#404 P1).
        let handle = match self.backend.show(&notice.content()).await {
            Ok(handle) => handle,
            Err(err) => {
                tracing::debug!(error = %err, "desktop notification not shown");
                return;
            }
        };
        self.shown.insert(
            notice.operation_id,
            Shown {
                handle,
                expires_at_unix: notice
                    .expires_at_unix
                    .unwrap_or_else(|| now.saturating_add(UNDATED_MAX_AGE_SECS)),
                undated: notice.expires_at_unix.is_none(),
            },
        );
    }

    /// Make room by dismissing the undated notice expiring first (shown
    /// earliest). `false` when every tracked notice carries its own expiry.
    async fn evict_oldest_undated(&mut self) -> bool {
        let oldest = self
            .shown
            .iter()
            .filter(|(_, shown)| shown.undated)
            .min_by_key(|(_, shown)| shown.expires_at_unix)
            .map(|(id, _)| id.clone());
        match oldest {
            Some(operation_id) => {
                self.dismiss(&operation_id).await;
                true
            }
            None => false,
        }
    }

    async fn dismiss(&mut self, operation_id: &str) {
        if let Some(Shown { handle, .. }) = self.shown.remove(operation_id) {
            if let Err(err) = self.backend.dismiss(&handle).await {
                tracing::debug!(error = %err, "desktop notification not dismissed");
            }
        }
    }

    async fn sweep_expired(&mut self, now: i64) {
        let expired: Vec<String> = self
            .shown
            .iter()
            .filter(|(_, shown)| shown.expires_at_unix <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for operation_id in expired {
            self.dismiss(&operation_id).await;
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{NoopBackend, NotifyError, NotifyFuture};
    use crate::content::NotificationContent;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct Recorder {
        events: Mutex<Vec<String>>,
        gate: Option<Arc<tokio::sync::Notify>>,
        fail_show: std::sync::atomic::AtomicBool,
    }

    struct Recording(Arc<Recorder>);

    impl DesktopNotifier for Recording {
        fn status(&self) -> NotifyStatus {
            NotifyStatus::Available { backend: "test" }
        }
        fn show<'a>(&'a self, c: &'a NotificationContent) -> NotifyFuture<'a, NotificationHandle> {
            Box::pin(async move {
                if let Some(gate) = &self.0.gate {
                    gate.notified().await;
                }
                if self.0.fail_show.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(NotifyError::Backend("refused".into()));
                }
                self.0
                    .events
                    .lock()
                    .unwrap()
                    .push(format!("show:{}", c.tag));
                Ok(NotificationHandle::new(c.tag.clone()))
            })
        }
        fn dismiss<'a>(&'a self, h: &'a NotificationHandle) -> NotifyFuture<'a, ()> {
            Box::pin(async move {
                self.0
                    .events
                    .lock()
                    .unwrap()
                    .push(format!("dismiss:{}", h.as_str()));
                Ok::<(), NotifyError>(())
            })
        }
    }

    fn notice(id: &str, expires: Option<i64>) -> ApprovalNotice {
        ApprovalNotice::new(id, "laptop", None, expires).unwrap()
    }

    async fn settle() {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn dedups_and_dismisses_on_resolution() {
        let recorder = Arc::new(Recorder::default());
        let handle = NotifyHandle::spawn(Box::new(Recording(Arc::clone(&recorder))));
        assert!(handle.notify_pending(notice("op_a", None)));
        assert!(handle.notify_pending(notice("op_a", None)));
        assert!(handle.notify_resolved("op_a"));
        assert!(handle.notify_resolved("op_unknown"));
        settle().await;
        assert_eq!(
            *recorder.events.lock().unwrap(),
            ["show:op_a", "dismiss:op_a"]
        );
    }

    #[tokio::test]
    async fn hung_backend_never_blocks_the_caller() {
        let recorder = Arc::new(Recorder {
            gate: Some(Arc::new(tokio::sync::Notify::new())),
            ..Recorder::default()
        });
        let handle = NotifyHandle::spawn(Box::new(Recording(recorder)));
        let mut accepted = 0;
        for n in 0..(CHANNEL_CAPACITY * 4) {
            if handle.notify_pending(notice(&format!("op_{n}"), None)) {
                accepted += 1;
            }
        }
        assert!(accepted <= CHANNEL_CAPACITY + 1, "accepted {accepted}");
    }

    #[tokio::test]
    async fn expired_notifications_are_swept() {
        let recorder = Arc::new(Recorder::default());
        let (tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        let mut actor = NotifyActor {
            backend: Box::new(Recording(Arc::clone(&recorder))),
            rx,
            shown: HashMap::new(),
        };
        drop(tx);
        actor.show(notice("op_old", Some(100))).await;
        actor.show(notice("op_new", Some(10_000))).await;
        actor.sweep_expired(5_000).await;
        assert_eq!(
            *recorder.events.lock().unwrap(),
            ["show:op_old", "show:op_new", "dismiss:op_old"]
        );
    }

    fn actor(recorder: &Arc<Recorder>) -> NotifyActor {
        let (_tx, rx) = mpsc::channel(CHANNEL_CAPACITY);
        NotifyActor {
            backend: Box::new(Recording(Arc::clone(recorder))),
            rx,
            shown: HashMap::new(),
        }
    }

    /// #404 P1: a failed show is not remembered, so a retry can succeed.
    #[tokio::test]
    async fn failed_show_is_not_tracked() {
        let recorder = Arc::new(Recorder::default());
        let mut actor = actor(&recorder);
        recorder
            .fail_show
            .store(true, std::sync::atomic::Ordering::SeqCst);
        actor.show(notice("op_a", None)).await;
        assert!(actor.shown.is_empty());
        recorder
            .fail_show
            .store(false, std::sync::atomic::Ordering::SeqCst);
        actor.show(notice("op_a", None)).await;
        assert_eq!(*recorder.events.lock().unwrap(), ["show:op_a"]);
    }

    /// #404 P1: undated notices age out and are evicted first when full.
    #[tokio::test]
    async fn undated_notices_age_out_and_never_pin_the_table() {
        let recorder = Arc::new(Recorder::default());
        let mut actor = actor(&recorder);
        actor.show_at(notice("op_undated", None), 1_000).await;
        actor
            .show_at(notice("op_dated", Some(i64::MAX)), 1_000)
            .await;
        actor.sweep_expired(1_000 + UNDATED_MAX_AGE_SECS).await;
        assert_eq!(actor.shown.len(), 1);
        assert!(actor.shown.contains_key("op_dated"));

        for n in 0..MAX_TRACKED - 1 {
            actor
                .show_at(notice(&format!("op_{n}"), None), i64::try_from(n).unwrap())
                .await;
        }
        assert_eq!(actor.shown.len(), MAX_TRACKED);
        actor.show_at(notice("op_late", None), 9_999).await;
        assert_eq!(actor.shown.len(), MAX_TRACKED);
        assert!(actor.shown.contains_key("op_late"));
        assert!(!actor.shown.contains_key("op_0"), "oldest undated evicted");
        assert!(actor.shown.contains_key("op_dated"));
    }

    #[test]
    fn unavailable_backend_spawns_nothing_and_reports_reason() {
        let handle = NotifyHandle::spawn(Box::new(NoopBackend::new("headless")));
        assert!(!handle.status().is_available());
        assert!(!handle.notify_pending(notice("op_a", None)));
        assert!(!NotifyHandle::disabled("off").notify_resolved("op_a"));
    }
}
