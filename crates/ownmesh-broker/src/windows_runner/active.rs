use ownmesh_broker_client::{
    operation_facts_digest, BrokerRequestV2, BrokerResponseV2, CancelIntentV2, PeerProcessBindV2,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::{response_error, WindowsJobRunner};
use crate::windows::WindowsBrokerRunner;

pub(super) struct ActiveExecution {
    request_id: String,
    operation_id: String,
    facts_digest: String,
    peer: Option<PeerProcessBindV2>,
    cancelled: Arc<AtomicBool>,
    // Serializes cancellation with resuming the suspended child.
    launch_gate: Arc<Mutex<()>>,
}

impl WindowsJobRunner {
    fn cancel_matching(
        &self,
        request_id: &str,
        nonce: &str,
        matches_intent: impl FnOnce(&ActiveExecution) -> bool,
    ) -> bool {
        let Ok(active) = self.active.lock() else {
            return false;
        };
        let Some(execution) = active.get(nonce) else {
            return false;
        };
        if execution.request_id != request_id || !matches_intent(execution) {
            return false;
        }
        let cancellation = Arc::clone(&execution.cancelled);
        let launch_gate = Arc::clone(&execution.launch_gate);
        drop(active);
        let _launch = launch_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cancellation.store(true, Ordering::Release);
        true
    }
}

impl WindowsBrokerRunner for WindowsJobRunner {
    fn run(&self, request: &BrokerRequestV2) -> BrokerResponseV2 {
        if self.stopping.load(Ordering::Acquire) {
            return response_error(
                &request.request_id,
                "Windows broker is stopping; refusing new Job execution".into(),
            );
        }
        let cancellation = Arc::new(AtomicBool::new(false));
        let launch_gate = Arc::new(Mutex::new(()));
        let execution = ActiveExecution {
            request_id: request.request_id.clone(),
            operation_id: request.operation_id.clone(),
            facts_digest: operation_facts_digest(&request.facts),
            peer: request
                .capability
                .as_ref()
                .map(|capability| capability.peer.clone()),
            cancelled: Arc::clone(&cancellation),
            launch_gate: Arc::clone(&launch_gate),
        };
        let registered = self.active.lock().map(|mut active| {
            active.insert(request.nonce.clone(), execution);
            // A Job registered as shutdown starts must enter already cancelled.
            if self.stopping.load(Ordering::Acquire) {
                cancellation.store(true, Ordering::Release);
            }
        });
        if registered.is_err() {
            return response_error(
                &request.request_id,
                "Windows active execution lock poisoned".into(),
            );
        }
        let result = self.run_checked(request, &cancellation, &launch_gate);
        if let Ok(mut active) = self.active.lock() {
            active.remove(&request.nonce);
        }
        match result {
            Ok(response) => response,
            Err(error) => response_error(&request.request_id, error),
        }
    }

    fn cancel(&self, request_id: &str, nonce: &str) -> bool {
        self.cancel_matching(request_id, nonce, |_| true)
    }

    fn cancel_intent(&self, intent: &CancelIntentV2, peer: &PeerProcessBindV2) -> bool {
        self.cancel_matching(
            &intent.target_request_id,
            &intent.target_nonce,
            |execution| {
                execution.operation_id == intent.target_operation_id
                    && execution.facts_digest == intent.target_facts_digest
                    && execution.peer.as_ref() == Some(peer)
            },
        )
    }

    fn cancel_all(&self) -> usize {
        self.stopping.store(true, Ordering::Release);
        let Ok(active) = self.active.lock() else {
            return 0;
        };
        let executions = active
            .values()
            .map(|execution| {
                (
                    Arc::clone(&execution.cancelled),
                    Arc::clone(&execution.launch_gate),
                )
            })
            .collect::<Vec<_>>();
        drop(active);
        for (cancellation, launch_gate) in &executions {
            let _launch = launch_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cancellation.store(true, Ordering::Release);
        }
        executions.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancel_intent_requires_all_target_fields_and_the_bound_peer() {
        let directory = tempfile::tempdir().unwrap();
        let runner = WindowsJobRunner::new(directory.path()).unwrap();
        let peer = PeerProcessBindV2 {
            pid: 123,
            uid: 0,
            executable_path: "daemon".into(),
            process_birth_id: 1,
            image_identity: "image".into(),
        };
        let cancellation = Arc::new(AtomicBool::new(false));
        runner.active.lock().unwrap().insert(
            "nonce".into(),
            ActiveExecution {
                request_id: "request".into(),
                operation_id: "operation".into(),
                facts_digest: "digest".into(),
                peer: Some(peer.clone()),
                cancelled: Arc::clone(&cancellation),
                launch_gate: Arc::new(Mutex::new(())),
            },
        );
        let mut intent = CancelIntentV2 {
            protocol_version: ownmesh_broker_client::BROKER_PROTOCOL_V2,
            request_id: "cancel-request".into(),
            operation_id: "cancel-operation".into(),
            nonce: "cancel-nonce".into(),
            issued_at_unix: 1,
            expires_at_unix: 2,
            target_request_id: "request".into(),
            target_nonce: "nonce".into(),
            target_operation_id: "wrong-operation".into(),
            target_facts_digest: "different-digest".into(),
            mac: String::new(),
        };
        assert!(!runner.cancel_intent(&intent, &peer));
        intent.target_operation_id = "operation".into();
        assert!(!runner.cancel_intent(&intent, &peer));
        intent.target_facts_digest = "digest".into();
        assert!(!runner.cancel_intent(
            &intent,
            &PeerProcessBindV2 {
                process_birth_id: 2,
                ..peer.clone()
            }
        ));
        assert!(!cancellation.load(Ordering::Acquire));
        assert!(runner.cancel_intent(&intent, &peer));
        assert!(cancellation.load(Ordering::Acquire));
    }
}
