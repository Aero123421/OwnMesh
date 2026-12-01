//! Agent transport supervisor (#413 P1, #248).
//!
//! Builds the Agent transport from the current local config and device
//! credential, and rebuilds it when the runtime asks (`daemon.unlock`,
//! `daemon.reload_transport` after `ownmesh device enroll`). A transport that
//! ended on a lockdown or a missing credential stays parked until such a
//! reload, so recovery never needs a daemon restart. A wipe ends the
//! supervisor so the daemon exits 78. Every (re)start passes back through the
//! persisted containment gate in `agent_transport::run`.

use crate::agent_transport::{self, AgentTransportConfig, ContainmentExit};
use crate::runtime::DaemonRuntime;
use ownmesh_config::{load_config, OwnMeshPaths};
use ownmesh_ipc::AgentRoutePresence;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex, Notify};
use tokio::task::JoinHandle;

/// Bound for a superseded transport to wind down on reload or shutdown.
const STOP_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct Supervisor {
    pub(super) paths: OwnMeshPaths,
    pub(super) runtime: Arc<Mutex<DaemonRuntime>>,
    pub(super) presence: watch::Sender<AgentRoutePresence>,
    pub(super) registry_notify: Arc<Notify>,
    pub(super) reload: Arc<Notify>,
}

struct Running {
    config: AgentTransportConfig,
    stop: watch::Sender<bool>,
    task: JoinHandle<Option<ContainmentExit>>,
}

enum Wake {
    Ended(Option<ContainmentExit>),
    Reload,
    Shutdown,
}

impl Supervisor {
    /// Run until shutdown (`None`) or a wipe (`Some(Wiped)`).
    pub(super) async fn run(self, mut shutdown: watch::Receiver<bool>) -> Option<ContainmentExit> {
        let mut current = None;
        loop {
            current = match self.reconcile(current).await {
                Ok(next) => next,
                Err(exit) => return Some(exit),
            };
            let wake = tokio::select! {
                ended = ended(current.as_mut()) => Wake::Ended(ended),
                () = self.reload.notified() => Wake::Reload,
                _ = shutdown.changed() => Wake::Shutdown,
            };
            match wake {
                Wake::Reload => {}
                Wake::Shutdown => return stop(current).await.err(),
                Wake::Ended(Some(exit @ ContainmentExit::Wiped { .. })) => return Some(exit),
                Wake::Ended(_) => {
                    // Lockdown or rejected state: park until a reload.
                    current = None;
                    tokio::select! {
                        () = self.reload.notified() => {}
                        _ = shutdown.changed() => return None,
                    }
                }
            }
        }
    }

    /// Keep a live transport whose binding is unchanged; otherwise stop it
    /// and start one from the current credential (if any).
    async fn reconcile(
        &self,
        current: Option<Running>,
    ) -> Result<Option<Running>, ContainmentExit> {
        let candidate = self.candidate();
        if let (Some(running), Some(config)) = (&current, &candidate) {
            if running.config.same_binding(config) && !running.task.is_finished() {
                return Ok(current);
            }
        }
        stop(current).await?;
        let Some(config) = candidate else {
            self.presence.send_replace(AgentRoutePresence::Disabled);
            return Ok(None);
        };
        let (stop, stop_rx) = watch::channel(false);
        let task = tokio::spawn(agent_transport::run(
            config.clone(),
            Some(Arc::clone(&self.runtime)),
            stop_rx,
            Some(self.presence.clone()),
        ));
        Ok(Some(Running { config, stop, task }))
    }

    fn candidate(&self) -> Option<AgentTransportConfig> {
        let cfg = load_config(&self.paths)
            .map_err(|error| tracing::error!(%error, "config reload failed; transport disabled"))
            .ok()?;
        match agent_transport::configured_transport(
            &self.paths,
            &cfg,
            Some(Arc::clone(&self.registry_notify)),
        ) {
            Ok(config) => {
                if config.is_none() {
                    tracing::info!(
                        "no active enrolled device credential; remote Agent transport disabled"
                    );
                }
                config
            }
            Err(error) => {
                // Fail closed for remote connectivity; local IPC stays up for repair.
                tracing::error!(%error, "remote Agent transport configuration rejected");
                None
            }
        }
    }
}

/// Resolve when the running transport ends; never without one.
async fn ended(current: Option<&mut Running>) -> Option<ContainmentExit> {
    match current {
        Some(running) => (&mut running.task).await.ok().flatten(),
        None => std::future::pending().await,
    }
}

/// Stop `current`; a wipe reported while stopping still wins.
async fn stop(current: Option<Running>) -> Result<(), ContainmentExit> {
    let Some(running) = current else {
        return Ok(());
    };
    let _ = running.stop.send(true);
    match tokio::time::timeout(STOP_TIMEOUT, running.task).await {
        Ok(Ok(Some(exit @ ContainmentExit::Wiped { .. }))) => Err(exit),
        _ => Ok(()),
    }
}
