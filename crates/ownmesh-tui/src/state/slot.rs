//! Async data slot: one in-flight request id, stale responses dropped, and the
//! last good snapshot kept through reloads and failures.

use crate::sanitize::SafeText;

/// Monotonic request id issued by the reducer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReqId(pub u64);

/// Why a slot has no fresh data. Each kind renders its own honest message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    /// `ownmeshd` endpoint missing or refusing connections.
    AgentOffline,
    /// The daemon answered but rejected this client's credential.
    AgentRefused,
    /// No control-plane server configured locally.
    NotConfigured,
    /// No usable login recorded for the configured server.
    SignInRequired,
    /// The server rejected the recorded login (refresh failed).
    LoginRejected,
    /// The sibling `ownmesh` CLI is not installed beside this binary.
    CliMissing,
    /// Anything else; the detail carries the sanitized reason.
    Other,
}

/// A failure with its sanitized detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fault {
    pub kind: FaultKind,
    pub detail: SafeText,
}

impl Fault {
    #[must_use]
    pub fn new(kind: FaultKind, detail: &str) -> Self {
        Self {
            kind,
            detail: SafeText::new(detail),
        }
    }

    #[must_use]
    pub fn bare(kind: FaultKind) -> Self {
        Self {
            kind,
            detail: SafeText::default(),
        }
    }
}

/// Observable slot state.
#[derive(Debug, Clone, PartialEq)]
pub enum Phase<T> {
    /// Never requested.
    Idle,
    /// A request is in flight; `previous` is still shown. `fault` is the
    /// last settled failure being retried, so a retry never looks healthy.
    Loading {
        previous: Option<T>,
        fault: Option<Fault>,
    },
    /// Fresh data from the latest request.
    Ready(T),
    /// The latest request failed; `previous` is shown as stale.
    Failed { fault: Fault, previous: Option<T> },
}

/// Data slot keyed by the latest request id.
#[derive(Debug, Clone, PartialEq)]
pub struct AsyncSlot<T> {
    phase: Phase<T>,
    latest_req_id: Option<ReqId>,
}

impl<T> Default for AsyncSlot<T> {
    fn default() -> Self {
        Self {
            phase: Phase::Idle,
            latest_req_id: None,
        }
    }
}

impl<T> AsyncSlot<T> {
    #[must_use]
    pub fn phase(&self) -> &Phase<T> {
        &self.phase
    }

    #[must_use]
    pub fn is_loading(&self) -> bool {
        self.latest_req_id.is_some()
    }

    /// Data from the latest settled success, still shown while it is being
    /// re-checked. `None` once the latest settled request failed.
    #[must_use]
    pub fn current(&self) -> Option<&T> {
        match &self.phase {
            Phase::Ready(value)
            | Phase::Loading {
                previous: Some(value),
                fault: None,
            } => Some(value),
            _ => None,
        }
    }

    /// Fresh or last-known data.
    #[must_use]
    pub fn data(&self) -> Option<&T> {
        match &self.phase {
            Phase::Ready(value) => Some(value),
            Phase::Loading { previous, .. } | Phase::Failed { previous, .. } => previous.as_ref(),
            Phase::Idle => None,
        }
    }

    /// Mutable fresh or last-known data (cursor movement).
    pub fn data_mut(&mut self) -> Option<&mut T> {
        match &mut self.phase {
            Phase::Ready(value) => Some(value),
            Phase::Loading { previous, .. } | Phase::Failed { previous, .. } => previous.as_mut(),
            Phase::Idle => None,
        }
    }

    /// True when shown data predates a failure.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.fault().is_some() && self.data().is_some()
    }

    /// The latest settled failure, also while it is being retried.
    #[must_use]
    pub fn fault(&self) -> Option<&Fault> {
        match &self.phase {
            Phase::Failed { fault, .. }
            | Phase::Loading {
                fault: Some(fault), ..
            } => Some(fault),
            _ => None,
        }
    }

    /// Start `req`; any older in-flight response becomes stale.
    pub fn begin(&mut self, req: ReqId) {
        let fault = self.fault().cloned();
        let previous = self.take_data();
        self.phase = Phase::Loading { previous, fault };
        self.latest_req_id = Some(req);
    }

    /// Accept the response for `req`. Returns `false` (and changes nothing)
    /// when `req` is not the latest request.
    pub fn resolve(&mut self, req: ReqId, result: Result<T, Fault>) -> bool {
        if self.latest_req_id != Some(req) {
            return false;
        }
        self.latest_req_id = None;
        let previous = self.take_data();
        self.phase = match result {
            Ok(value) => Phase::Ready(value),
            Err(fault) => Phase::Failed { fault, previous },
        };
        true
    }

    /// Fail without a request (prerequisite known missing); cancels any
    /// in-flight request and keeps the last snapshot as stale.
    pub fn fail_now(&mut self, fault: Fault) {
        self.latest_req_id = None;
        let previous = self.take_data();
        self.phase = Phase::Failed { fault, previous };
    }

    fn take_data(&mut self) -> Option<T> {
        match std::mem::replace(&mut self.phase, Phase::Idle) {
            Phase::Ready(value) => Some(value),
            Phase::Loading { previous, .. } | Phase::Failed { previous, .. } => previous,
            Phase::Idle => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn other(detail: &str) -> Fault {
        Fault::new(FaultKind::Other, detail)
    }

    #[test]
    fn stale_responses_are_dropped() {
        let mut slot: AsyncSlot<u32> = AsyncSlot::default();
        slot.begin(ReqId(1));
        slot.begin(ReqId(2));
        assert!(
            !slot.resolve(ReqId(1), Ok(10)),
            "older request must be dropped"
        );
        assert!(slot.is_loading());
        assert!(slot.resolve(ReqId(2), Ok(20)));
        assert_eq!(slot.current(), Some(&20));
        assert!(!slot.resolve(ReqId(2), Ok(30)), "a request resolves once");
        assert_eq!(slot.current(), Some(&20));
    }

    #[test]
    fn failure_keeps_previous_snapshot_as_stale() {
        let mut slot: AsyncSlot<u32> = AsyncSlot::default();
        slot.begin(ReqId(1));
        slot.resolve(ReqId(1), Ok(7));
        slot.begin(ReqId(2));
        assert_eq!(slot.data(), Some(&7), "reload keeps showing the snapshot");
        slot.resolve(ReqId(2), Err(other("boom")));
        assert_eq!(slot.data(), Some(&7));
        assert!(slot.current().is_none());
        assert!(slot.is_stale());
        assert_eq!(slot.fault().map(|f| f.detail.as_str()), Some("boom"));
    }

    #[test]
    fn a_retry_after_failure_is_never_current() {
        let mut slot: AsyncSlot<u32> = AsyncSlot::default();
        slot.begin(ReqId(1));
        slot.resolve(ReqId(1), Ok(7));
        slot.begin(ReqId(2));
        assert_eq!(
            slot.current(),
            Some(&7),
            "re-checking a success stays current"
        );
        slot.resolve(ReqId(2), Err(other("gone")));
        slot.begin(ReqId(3));
        assert!(
            slot.current().is_none(),
            "a retry must not resurrect stale data"
        );
        assert!(slot.is_stale());
        assert_eq!(slot.fault().map(|f| f.detail.as_str()), Some("gone"));
        slot.resolve(ReqId(3), Ok(8));
        assert_eq!(slot.current(), Some(&8));
        assert!(slot.fault().is_none());
    }

    #[test]
    fn fail_now_cancels_in_flight_request() {
        let mut slot: AsyncSlot<u32> = AsyncSlot::default();
        slot.begin(ReqId(4));
        slot.fail_now(Fault::bare(FaultKind::AgentOffline));
        assert!(!slot.resolve(ReqId(4), Ok(1)));
        assert_eq!(slot.fault().map(|f| f.kind), Some(FaultKind::AgentOffline));
        assert!(
            slot.data().is_none(),
            "unknown is never shown as empty data"
        );
    }
}
