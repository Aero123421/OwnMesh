//! Effect executor: performs I/O off the reducer and reports results back as
//! [`Action`]s over a channel. Nothing here blocks the event loop.

pub mod control_plane;
pub mod doctor;
pub mod ipc;
pub mod local;
pub mod parse;
pub mod setup;
pub mod suspend;

use crate::action::{Action, Loaded};
use crate::effect::Effect;
use crate::sanitize::SafeText;
use crate::state::{Fault, FaultKind};
use ownmesh_config::OwnMeshPaths;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

struct Shared {
    paths: OwnMeshPaths,
    cli: Option<PathBuf>,
    cloud: control_plane::SharedSession,
}

/// Cheap, cloneable handle that spawns one task per effect.
#[derive(Clone)]
pub struct Worker {
    shared: Arc<Shared>,
    tx: UnboundedSender<Action>,
}

fn join_fault(error: &tokio::task::JoinError) -> Fault {
    Fault::new(FaultKind::Other, &format!("worker task failed: {error}"))
}

impl Worker {
    #[must_use]
    pub fn new(paths: OwnMeshPaths, cli: Option<PathBuf>, tx: UnboundedSender<Action>) -> Self {
        Self {
            shared: Arc::new(Shared {
                paths,
                cli,
                cloud: control_plane::SharedSession::default(),
            }),
            tx,
        }
    }

    /// Start `effect` in the background. `Suspend` is handled by the runtime.
    ///
    /// Every request gets an answer: if the task panics, its request is
    /// failed explicitly instead of leaving a spinner running forever.
    pub fn spawn(&self, effect: Effect) {
        let shared = Arc::clone(&self.shared);
        let tx = self.tx.clone();
        let request = effect.clone();
        tokio::spawn(async move {
            let task = tokio::spawn(async move { execute(&shared, effect).await });
            let loaded = task.await.unwrap_or_else(|error| {
                tracing::error!(%error, "worker task failed");
                failure(&request, &format!("worker task failed: {error}"))
            });
            if let Some(loaded) = loaded {
                let _ = tx.send(Action::Loaded(loaded));
            }
        });
    }
}

/// The failed answer to `effect` (used when its task could not finish).
fn failure(effect: &Effect, detail: &str) -> Option<Loaded> {
    let fault = || Fault::new(FaultKind::Other, detail);
    let text = || SafeText::new(detail);
    Some(match effect {
        Effect::LoadLocal(req) => Loaded::Local(*req, Err(fault())),
        Effect::FetchAgent { req, .. } => Loaded::Agent(*req, Err(fault())),
        Effect::FetchApprovals(req) => Loaded::Approvals(*req, Err(fault())),
        Effect::FetchSessions(req) => Loaded::Sessions(*req, Err(fault())),
        Effect::FetchWorkspaces(req) => Loaded::Workspaces(*req, Err(fault())),
        Effect::FetchTransfers(req) => Loaded::Transfers(*req, Err(fault())),
        Effect::FetchDevices(req) => Loaded::Devices(*req, Err(fault())),
        Effect::RunDoctor(req) => Loaded::Doctor(*req, Err(fault())),
        Effect::SaveSettings { req, .. } => Loaded::SettingsSaved(*req, Err(text())),
        Effect::InspectCustody(req) => Loaded::Custody(*req, Err(text())),
        Effect::RepairCustody(req) => Loaded::CustodyRepaired(*req, Err(text())),
        Effect::ApplyConfig { req, .. } => Loaded::ConfigApplied(*req, Err(text())),
        Effect::Suspend(_) => return None,
    })
}

/// Run blocking filesystem work off the async threads.
async fn blocking<T: Send + 'static>(
    shared: &Arc<Shared>,
    work: impl FnOnce(&OwnMeshPaths) -> T + Send + 'static,
) -> Result<T, tokio::task::JoinError> {
    let shared = Arc::clone(shared);
    tokio::task::spawn_blocking(move || work(&shared.paths)).await
}

async fn execute(shared: &Arc<Shared>, effect: Effect) -> Option<Loaded> {
    let paths = &shared.paths;
    Some(match effect {
        Effect::LoadLocal(req) => {
            let snapshot = blocking(shared, local::load_snapshot).await;
            Loaded::Local(req, snapshot.map_err(|e| join_fault(&e)))
        }
        Effect::FetchAgent { req, delay_ms } => {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Loaded::Agent(req, ipc::status(paths).await)
        }
        Effect::FetchApprovals(req) => {
            let value = ipc::call(paths, ownmesh_ipc::methods::APPROVAL_LIST).await;
            Loaded::Approvals(req, value.and_then(|v| parse::approvals(&v)))
        }
        Effect::FetchSessions(req) => {
            let value = ipc::call(paths, "session.list").await;
            Loaded::Sessions(req, value.and_then(|v| parse::sessions(&v)))
        }
        Effect::FetchWorkspaces(req) => {
            let value = ipc::call(paths, "ops.workspace.list").await;
            Loaded::Workspaces(req, value.and_then(|v| parse::workspaces(&v)))
        }
        Effect::FetchTransfers(req) => {
            let value = ipc::call(paths, ownmesh_ipc::methods::TRANSFER_LIST).await;
            Loaded::Transfers(req, value.and_then(|v| parse::transfers(&v)))
        }
        Effect::FetchDevices(req) => Loaded::Devices(
            req,
            control_plane::fetch_devices(paths, &shared.cloud).await,
        ),
        Effect::RunDoctor(req) => Loaded::Doctor(req, doctor::run(shared.cli.as_deref()).await),
        Effect::SaveSettings { req, lang, preset } => {
            let saved = blocking(shared, move |paths| {
                setup::save_settings(paths, lang, preset)
            })
            .await;
            Loaded::SettingsSaved(
                req,
                saved.unwrap_or_else(|e| Err(SafeText::new(&e.to_string()))),
            )
        }
        Effect::InspectCustody(req) => {
            let found = blocking(shared, local::inspect_custody).await;
            Loaded::Custody(
                req,
                found.unwrap_or_else(|e| Err(SafeText::new(&e.to_string()))),
            )
        }
        Effect::RepairCustody(req) => {
            let left = blocking(shared, local::repair_custody).await;
            Loaded::CustodyRepaired(
                req,
                left.unwrap_or_else(|e| Err(SafeText::new(&e.to_string()))),
            )
        }
        Effect::ApplyConfig { req, request } => {
            let applied = blocking(shared, move |paths| {
                setup::apply_setup_request(paths, &request)
            })
            .await;
            Loaded::ConfigApplied(
                req,
                applied.unwrap_or_else(|e| Err(SafeText::new(&e.to_string()))),
            )
        }
        Effect::Suspend(_) => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ReqId;

    #[test]
    fn every_background_effect_has_a_failure_answer() {
        let req = ReqId(7);
        let effects = [
            Effect::LoadLocal(req),
            Effect::FetchAgent { req, delay_ms: 0 },
            Effect::FetchApprovals(req),
            Effect::FetchSessions(req),
            Effect::FetchWorkspaces(req),
            Effect::FetchTransfers(req),
            Effect::FetchDevices(req),
            Effect::RunDoctor(req),
            Effect::InspectCustody(req),
            Effect::RepairCustody(req),
        ];
        for effect in effects {
            let loaded = failure(&effect, "boom").expect("answer");
            assert!(format!("{loaded:?}").contains("ReqId(7)"), "{loaded:?}");
            assert!(format!("{loaded:?}").contains("boom"), "{loaded:?}");
        }
        assert!(failure(
            &Effect::Suspend(crate::effect::SuspendJob::Reauthenticate),
            "x"
        )
        .is_none());
    }
}
