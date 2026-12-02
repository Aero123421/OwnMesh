//! `session.terminate` for [`DaemonRuntime`], split from `runtime_session.rs`.
//!
//! A sidecar-backed (persistent) session is always torn down through the
//! transition journal and the supervisor, for one exact lease and for the
//! local `all` sweep alike (#332). Removing only the registry row would orphan
//! a live PTY host that the daemon no longer tracks.

use super::{
    app_error, is_remote_runtime_principal, json, parse_params, principal_journal_key, session_err,
    ClientIdentity, DaemonRuntime, Deserialize, IpcError, IpcResult, SidecarHostBinding,
    TransitionKind, TransitionPhase, TransitionRecord, TransitionTarget, Value,
};
use ownmesh_session::ControllerLease;

/// One sidecar-backed session to tear down under an exact controller seat.
struct SidecarTermination {
    session_id: String,
    workspace_id: String,
    principal: String,
    lease: ControllerLease,
    old_binding: SidecarHostBinding,
    transition_id: String,
    now: i64,
}

fn terminate_transition_id(session_id: &str, lease_id: &str, epoch: u64) -> String {
    format!("terminate:{session_id}:{lease_id}:{epoch}")
}

impl DaemonRuntime {
    pub(in crate::runtime) async fn handle_session_terminate(
        &mut self,
        params: Option<Value>,
        client: &ClientIdentity,
    ) -> IpcResult<Value> {
        #[derive(Deserialize)]
        struct P {
            #[serde(default)]
            id: Option<String>,
            /// Public MCP's canonical field; accept it as an exact alias for
            /// the local IPC `id` without allowing the two to disagree.
            #[serde(default)]
            session_id: Option<String>,
            #[serde(default)]
            all: bool,
            #[serde(default)]
            workspace_id: Option<String>,
            #[serde(default)]
            lease_id: Option<String>,
            #[serde(default)]
            controller_epoch: Option<u64>,
            /// Agent transport operation key; enables the exact-once journal.
            #[serde(default)]
            idempotency_key: Option<String>,
        }
        let p: P = parse_params(params)?;
        let principal = client.client_name.clone();
        // Exact-once remote mutation (P0-B review): a retried terminate after
        // response loss replays the first receipt instead of re-running the
        // terminal transition (which would fail as a stale lease CAS) or
        // issuing a second sidecar termination.
        let journal_key = p
            .idempotency_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .map(|key| principal_journal_key(&principal, key));
        if let Some(replayed) = self.remote_mutation_receipt(journal_key.as_ref())? {
            return Ok(replayed);
        }
        let now = self.prepare_session_access()?;
        if p.all {
            return self.terminate_all_controlled(&principal, now).await;
        }
        if p.id.is_some() && p.session_id.is_some() && p.id != p.session_id {
            return Err(IpcError::Remote {
                code: app_error::INVALID_PARAMS,
                message: "id and session_id disagree".into(),
            });
        }
        let id = p.id.or(p.session_id).ok_or_else(|| IpcError::Remote {
            code: app_error::INVALID_PARAMS,
            message: "id or all required".into(),
        })?;
        let bound_ws = self.require_session_workspace(&id, p.workspace_id.as_deref())?;
        if is_remote_runtime_principal(&principal) {
            let lease_id = p
                .lease_id
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| IpcError::Remote {
                    code: app_error::INVALID_PARAMS,
                    message: "session.terminate requires lease_id for remote principals".into(),
                })?;
            let epoch = p.controller_epoch.ok_or_else(|| IpcError::Remote {
                code: app_error::INVALID_PARAMS,
                message: "session.terminate requires controller_epoch for remote principals".into(),
            })?;
            self.sessions
                .authorize_controller_lease(&id, &principal, lease_id, epoch, now)
                .map_err(session_err)?;
        } else {
            self.require_controller(&id, &principal, now)?;
        }
        // P0-A fail-closed fencing: an unresolved sidecar transition record
        // for this session means a claim/detach/give/close/terminate intent
        // is ambiguous. Terminating must not race that ambiguity — only the
        // supervisor replay path may mutate the session's terminal state.
        self.fence_ambiguous_transition(&id)?;
        let _ = self.drain_live_output_into_session(&id);
        let snapshot = self.sessions.clone();
        let mut preview = self.sessions.clone();
        let info = self.sessions.get(&id).map_err(session_err)?;
        let sidecar = info.sidecar_host.clone();
        let active = info.controller.clone().ok_or_else(|| IpcError::Remote {
            code: app_error::CONFLICT,
            message: "session has no active controller".into(),
        })?;
        preview.terminate(&id).map_err(session_err)?;
        // The durable exact-once marker is reserved only after every local
        // preflight passed; any later error deliberately leaves it in place
        // (fail-closed: a retry must not re-apply an uncertain sidecar
        // termination). Every success path below stores the completed receipt.
        let operation_id = self
            .active_remote_operation_id
            .clone()
            .unwrap_or_else(|| Self::new_id("op_"));
        self.begin_idempotent(journal_key.as_ref(), &operation_id)?;
        let reconciled = if let Some(old_binding) = sidecar {
            let transition_id = terminate_transition_id(
                &id,
                p.lease_id.as_deref().unwrap_or(&active.lease_id),
                p.controller_epoch.unwrap_or(active.epoch),
            );
            self.terminate_sidecar_session(SidecarTermination {
                session_id: id.clone(),
                workspace_id: bound_ws.clone(),
                principal,
                lease: active,
                old_binding,
                transition_id,
                now,
            })
            .await?
        } else {
            self.sessions = preview;
            self.commit_sessions(snapshot)?;
            self.stop_live_host(&id);
            false
        };
        let mut body = json!({
            "terminated": 1,
            "session_id": id,
            "workspace_id": bound_ws,
            // Additive exact-once marker (ADR 0010 §1b).
            "operation_id": operation_id,
        });
        if reconciled {
            body["reconciled"] = json!(true);
        }
        self.store_session_mutation_receipt(journal_key.as_ref(), &operation_id, body)
    }

    /// Local mass-terminate of every session `principal` actively controls.
    async fn terminate_all_controlled(&mut self, principal: &str, now: i64) -> IpcResult<Value> {
        if is_remote_runtime_principal(principal) {
            return Err(IpcError::Remote {
                code: app_error::POLICY_DENIED,
                message: "remote session.terminate all is forbidden; terminate one exact lease"
                    .into(),
            });
        }
        let controlled: Vec<_> = self
            .sessions
            .list()
            .into_iter()
            .filter_map(|info| {
                let lease = info
                    .active_controller(now)
                    .filter(|lease| lease.principal_id == principal)?
                    .clone();
                Some((info.id, lease, info.sidecar_host))
            })
            .collect();
        // P0-A fail-closed fencing: mass-terminate must not bypass the
        // transition journal for a session with an unresolved record.
        for (id, _, _) in &controlled {
            self.fence_ambiguous_transition(id)?;
        }
        let mut embedded = Vec::new();
        let mut sidecars = Vec::new();
        for (id, lease, sidecar) in controlled {
            let _ = self.drain_live_output_into_session(&id);
            if let Some(old_binding) = sidecar {
                sidecars.push(SidecarTermination {
                    workspace_id: self.require_session_workspace(&id, None)?,
                    transition_id: terminate_transition_id(&id, &lease.lease_id, lease.epoch),
                    session_id: id,
                    principal: principal.to_owned(),
                    lease,
                    old_binding,
                    now,
                });
            } else {
                embedded.push(id);
            }
        }
        // Snapshot after draining so a failed commit keeps the drained output.
        let snapshot = self.sessions.clone();
        for id in &embedded {
            self.sessions.terminate(id).map_err(session_err)?;
        }
        self.commit_sessions(snapshot)?;
        for id in &embedded {
            self.stop_live_host(id);
        }
        // Each persistent session commits on its own: a sidecar that was
        // already told to terminate cannot be rolled back with the batch.
        let mut terminated = embedded.len();
        for termination in sidecars {
            self.terminate_sidecar_session(termination).await?;
            terminated += 1;
        }
        Ok(json!({ "terminated": terminated, "all": true }))
    }

    /// Journal intent, ask the supervisor to terminate the exact host, then
    /// remove the registry row. Returns `true` when the outcome was reconciled
    /// from recovery state instead of applied by this call.
    async fn terminate_sidecar_session(&mut self, t: SidecarTermination) -> IpcResult<bool> {
        let id = t.session_id.as_str();
        let binding = self.verified_sidecar_binding_from(id, &t.old_binding)?;
        if self.ensure_remote_supervisor().await.is_err() {
            self.reconcile_terminal_after_supervisor_failure(id, TransitionKind::Terminate)?;
            return Ok(true);
        }
        // Interrupted-open recovery may have acknowledged termination and
        // closed this row while reconnecting the supervisor. Complete the
        // requested removal locally instead of sending a different
        // transition id to the existing termination receipt.
        match self.sessions.get(id) {
            Ok(current) if current.sidecar_host.is_none() => {
                let snapshot = self.sessions.clone();
                self.sessions.terminate(id).map_err(session_err)?;
                self.commit_sessions(snapshot)?;
                return Ok(true);
            }
            Err(ownmesh_session::SessionError::NotFound) => return Ok(true),
            Ok(_) => {}
            Err(error) => return Err(session_err(error)),
        }
        let record = TransitionRecord {
            transition_id: t.transition_id.clone(),
            kind: TransitionKind::Terminate,
            phase: TransitionPhase::Intent,
            session_id: t.session_id.clone(),
            device_id: t.old_binding.device_id.clone(),
            workspace_id: t.workspace_id,
            authenticated_principal: t.principal.clone(),
            old_binding: t.old_binding.clone(),
            target: TransitionTarget {
                principal: t.principal,
                controller_epoch: t.lease.epoch,
                binding_expires_unix: t.lease.expires_unix,
                controller_attached: true,
                lease_id: Some(t.lease.lease_id.clone()),
                terminal: true,
            },
            new_binding: None,
            created_unix: t.now,
            expires_unix: t.old_binding.host_expires_unix,
        };
        self.transition_journal
            .begin(record)
            .map_err(|e| IpcError::Remote {
                code: app_error::INTERNAL,
                message: format!("begin sidecar terminate journal: {e}"),
            })?;
        let proxy = self.supervisor.as_ref().ok_or_else(|| IpcError::Remote {
            code: app_error::CONFLICT,
            message: "sidecar unavailable after bootstrap".into(),
        })?;
        proxy
            .terminate(&binding, t.transition_id.clone())
            .await
            .map_err(|e| IpcError::Remote {
                code: app_error::CONFLICT,
                message: format!("sidecar terminate failed: {e}"),
            })?;
        self.transition_journal
            .mark_terminal_applied(&t.transition_id)
            .map_err(|e| IpcError::Remote {
                code: app_error::INTERNAL,
                message: format!("mark sidecar terminate journal: {e}"),
            })?;
        // `SessionManager::terminate` removes the entry, which is the durable
        // binding clear.
        let snapshot = self.sessions.clone();
        self.sessions.terminate(id).map_err(session_err)?;
        self.commit_sessions(snapshot)?;
        self.transition_journal
            .clear(&t.transition_id)
            .map_err(|e| IpcError::Remote {
                code: app_error::INTERNAL,
                message: format!("clear sidecar terminate journal: {e}"),
            })?;
        Ok(false)
    }

    /// Unconditional best-effort teardown of all live embedded and
    /// sidecar-supervised sessions before remote wipe deletes
    /// `session-supervisor/` and `sessions/`. Never filters by controller
    /// principal or lease expiry, and never spawns a new sidecar process.
    pub async fn terminate_all_sessions_for_wipe(&mut self) {
        let embedded: Vec<_> = self.live_hosts.drain().collect();
        for (id, mut host) in embedded {
            if let Err(error) = host.terminate() {
                tracing::warn!(session_id = %id, %error, "wipe embedded session terminate failed");
            }
            let _ = self.sessions.set_host_pid(&id, None);
        }

        let sidecar_targets: Vec<(String, SidecarHostBinding)> = self
            .sessions
            .list()
            .into_iter()
            .filter_map(|info| {
                info.sidecar_host
                    .clone()
                    .map(|binding| (info.id.clone(), binding))
            })
            .collect();

        if !sidecar_targets.is_empty() {
            let existing = if self.supervisor.is_some() {
                self.supervisor.take()
            } else {
                let cred_dir = self
                    .paths
                    .state_dir
                    .join(crate::runtime::state_inventory::SESSION_SUPERVISOR_DIR)
                    .join("session-supervisor-credentials");
                if let Ok(management) = ownmesh_ipc::read_management_credential(&cred_dir) {
                    let endpoint = ownmesh_ipc::Endpoint::default_for(
                        &self.paths.runtime_dir,
                        ownmesh_ipc::IpcBus::SessionSupervisor,
                    );
                    ownmesh_session_host::SupervisorClient::bootstrap(
                        endpoint,
                        self.paths.runtime_dir.clone(),
                        management,
                    )
                    .await
                    .ok()
                } else {
                    None
                }
            };

            if let Some(proxy) = existing {
                for (id, binding) in sidecar_targets {
                    match self.verified_sidecar_binding_from(&id, &binding) {
                        Ok(verified) => {
                            let tx_id = format!("wipe:{id}:{}", binding.controller_epoch);
                            if let Err(error) = proxy.terminate(&verified, tx_id).await {
                                tracing::warn!(
                                    session_id = %id,
                                    %error,
                                    "wipe sidecar session terminate failed"
                                );
                            }
                        }
                        Err(error) => {
                            tracing::warn!(
                                session_id = %id,
                                %error,
                                "wipe sidecar binding verify failed"
                            );
                        }
                    }
                }
            }
        }
        self.supervisor = None;
    }
}
