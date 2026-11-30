//! In-process state behind the persistent local session-supervisor IPC service.

use crate::pty_host::RawDrainOutput;
use crate::{
    HostIoMode, HostManifest, LiveHost, OwnerSpool, SpoolPage, StructuredProcessHost,
    SUPERVISOR_SPOOL_MAX_BYTES,
};
use ownmesh_session::{PtyCommand, PtySize};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::{Mutex, OwnedMutexGuard};

const MAX_STDIN_BYTES: usize = 64 * 1024;
const MAX_HOSTS: usize = 64;

/// Exact host attachment facts supplied by the authenticated daemon client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorBinding {
    pub session_id: String,
    pub device_id: String,
    pub workspace_id: String,
    pub owner_principal: String,
    pub host_nonce: String,
    pub controller_epoch: u64,
}

impl SupervisorBinding {
    fn matches(&self, manifest: &HostManifest) -> bool {
        self.session_id == manifest.session_id
            && self.device_id == manifest.device_id
            && self.workspace_id == manifest.workspace_id
            && self.owner_principal == manifest.owner_principal
            && self.host_nonce == manifest.host_nonce
            && self.controller_epoch == manifest.controller_epoch
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupervisorStatus {
    pub pid: Option<u32>,
    /// OS-derived process birth witness for `pid`, used by a restarted daemon
    /// to distinguish a dead child from a reused numeric PID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_birth_id: Option<u64>,
    /// Compatibility aggregate; structured hosts expose the two bounded
    /// streams below so callers never mistake stderr for stdout replay.
    pub pending_output_bytes: usize,
    pub pending_stdout_bytes: usize,
    pub pending_stderr_bytes: usize,
    pub exited: bool,
}

struct Hosted {
    meta: Arc<Mutex<HostMetadata>>,
    input: Arc<Mutex<()>>,
    host: HostedHost,
}

struct HostMetadata {
    manifest: HostManifest,
    spool: OwnerSpool,
    stderr_spool: Option<OwnerSpool>,
    retired: bool,
}

impl Hosted {
    async fn active(&self) -> Result<OwnedMutexGuard<HostMetadata>, String> {
        let meta = Arc::clone(&self.meta).lock_owned().await;
        if meta.retired {
            return Err("supervisor host unavailable".into());
        }
        Ok(meta)
    }

    async fn for_transition(&self) -> Result<OwnedMutexGuard<HostMetadata>, String> {
        let meta = self.active().await?;
        // An accepted write may still be in the OS. Do not issue a successor
        // capability until that write finishes. Termination can still kill it.
        drop(
            self.input
                .try_lock()
                .map_err(|_| "supervisor stdin write in progress")?,
        );
        Ok(meta)
    }
}

enum HostedHost {
    Pty(LiveHost),
    Structured(StructuredProcessHost),
}

impl HostedHost {
    fn write(&self, bytes: &[u8]) -> Result<(), String> {
        match self {
            Self::Pty(h) => h.write_stdin(bytes),
            Self::Structured(h) => h.write_frame(bytes),
        }
    }
    fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        match self {
            Self::Pty(h) => h.resize(cols, rows),
            Self::Structured(_) => Err("structured pipe hosts cannot resize".into()),
        }
    }
    fn drain(&self, stderr: bool, max: usize) -> Result<RawDrainOutput, String> {
        match self {
            Self::Pty(h) if stderr => Ok((Vec::new(), false, h.is_exited(), None, 0)),
            Self::Pty(h) => h.drain_output_bytes(max),
            Self::Structured(h) if stderr => h.drain_stderr(max),
            Self::Structured(h) => h.drain_stdout(max),
        }
    }
    fn terminate(&self) -> Result<(), String> {
        match self {
            Self::Pty(h) => h.terminate_shared(),
            Self::Structured(h) => h.terminate_shared(),
        }
    }
    fn status(&self) -> SupervisorStatus {
        match self {
            Self::Pty(h) => status(h),
            Self::Structured(h) => SupervisorStatus {
                pid: h.handle.pid,
                process_birth_id: birth_witness(h.handle.pid),
                pending_output_bytes: h.pending_output_bytes(),
                pending_stdout_bytes: h.pending_stdout_bytes(),
                pending_stderr_bytes: h.pending_stderr_bytes(),
                exited: child_has_exited(h.handle.pid, h.is_exited()),
            },
        }
    }
}

/// Bounded supervisor host map. A disconnected daemon client leaves this
/// singleton state alive; an actual sidecar process exit drops `LiveHost` and
/// terminates its process tree as a deliberate crash-cleanup policy.
type HostRegistry = Arc<Mutex<HashMap<String, Option<Arc<Hosted>>>>>;

pub struct SupervisorState {
    // A None entry reserves quota and identity during spawn. A live entry
    // remains tracked until death is confirmed, including during termination.
    hosts: HostRegistry,
    root: std::path::PathBuf,
}

impl SupervisorState {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            hosts: HostRegistry::default(),
            root: root.as_ref().to_path_buf(),
        }
    }

    pub async fn spawn(
        &self,
        manifest: HostManifest,
        command: PtyCommand,
        size: PtySize,
    ) -> Result<SupervisorBinding, String> {
        self.spawn_with_io(manifest, command, size, HostIoMode::Pty)
            .await
    }

    pub async fn spawn_with_io(
        &self,
        manifest: HostManifest,
        command: PtyCommand,
        size: PtySize,
        io_mode: HostIoMode,
    ) -> Result<SupervisorBinding, String> {
        manifest.validate()?;
        manifest.validate_runtime_lifetimes(unix_now())?;
        {
            let mut hosts = self.hosts.lock().await;
            if hosts.len() >= MAX_HOSTS {
                return Err("supervisor host quota reached".into());
            }
            if hosts.contains_key(&manifest.session_id) {
                return Err("supervisor host already live".into());
            }
            hosts.insert(manifest.session_id.clone(), None);
        }
        let hosts = Arc::clone(&self.hosts);
        let root = self.root.clone();
        let binding = binding_of(&manifest);
        // The worker owns reservation completion even if the RPC is dropped.
        let id = binding.session_id.clone();
        let done = tokio::task::spawn_blocking(move || {
            let hosted = spawn_host(&root, manifest, &command, size, io_mode);
            let mut hosts = hosts.blocking_lock();
            match hosted {
                Ok(hosted) => {
                    hosts.insert(id, Some(Arc::new(hosted)));
                    Ok(())
                }
                Err(err) => {
                    hosts.remove(&id);
                    Err(err)
                }
            }
        })
        .await;
        match done {
            Ok(result) => result?,
            Err(error) => {
                self.hosts.lock().await.remove(&binding.session_id);
                return Err(error.to_string());
            }
        }
        Ok(binding)
    }

    pub async fn reattach(&self, binding: &SupervisorBinding) -> Result<SupervisorStatus, String> {
        let host = self.host(&binding.session_id).await?;
        let meta = host.active().await?;
        exact_identity(binding, &meta.manifest)?;
        Ok(host.host.status())
    }

    /// Binding-independent liveness proof used by daemon transition recovery.
    pub async fn host_live(&self, session_id: &str) -> bool {
        self.hosts.lock().await.contains_key(session_id)
    }

    async fn host(&self, session_id: &str) -> Result<Arc<Hosted>, String> {
        self.hosts
            .lock()
            .await
            .get(session_id)
            .and_then(Clone::clone)
            .ok_or_else(|| "supervisor host unavailable".into())
    }

    pub async fn write(&self, binding: &SupervisorBinding, bytes: &[u8]) -> Result<(), String> {
        if bytes.len() > MAX_STDIN_BYTES {
            return Err("supervisor stdin frame exceeds budget".into());
        }
        let hosted = self.host(&binding.session_id).await?;
        let meta = hosted.active().await?;
        exact(binding, &meta.manifest)?;
        let input = Arc::clone(&hosted.input)
            .try_lock_owned()
            .map_err(|_| "supervisor stdin write in progress")?;
        drop(meta);
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || {
            let _input = input;
            hosted.host.write(&bytes)
        })
        .await
        .map_err(|err| err.to_string())?
    }

    pub async fn resize(
        &self,
        binding: &SupervisorBinding,
        cols: u16,
        rows: u16,
    ) -> Result<(), String> {
        if cols == 0 || rows == 0 || cols > 512 || rows > 512 {
            return Err("invalid supervisor PTY size".into());
        }
        let hosted = self.host(&binding.session_id).await?;
        let meta = hosted.active().await?;
        exact(binding, &meta.manifest)?;
        hosted.host.resize(cols, rows)
    }

    pub async fn drain(
        &self,
        binding: &SupervisorBinding,
        offset: u64,
        max_bytes: usize,
        stderr: bool,
    ) -> Result<SpoolPage, String> {
        if !(1..=SUPERVISOR_SPOOL_MAX_BYTES).contains(&max_bytes) {
            return Err("invalid supervisor spool page budget".into());
        }
        let hosted = self.host(&binding.session_id).await?;
        let meta = hosted.active().await?;
        exact(binding, &meta.manifest)?;
        // Keep the exact generation locked across the durable append, but do
        // not block the runtime or other hosts on this host's filesystem I/O.
        tokio::task::spawn_blocking(move || {
            let spool = if stderr {
                meta.stderr_spool
                    .as_ref()
                    .ok_or("stderr stream unavailable")?
            } else {
                &meta.spool
            };
            let (bytes, truncated, _, _, _) = hosted.host.drain(stderr, max_bytes)?;
            if !bytes.is_empty() {
                spool.append(&bytes)?;
            }
            let mut page = spool.read_page(offset, max_bytes)?;
            page.truncated |= truncated;
            Ok(page)
        })
        .await
        .map_err(|err| err.to_string())?
    }

    /// Transfer a live PTY only after exact possession of its previous binding.
    /// The controller epoch and freshly generated host nonce change together,
    /// invalidating every old daemon/client capability before the successor can
    /// write, resize, replay, or terminate the host.
    pub async fn rotate_binding(
        &self,
        previous: &SupervisorBinding,
        next_owner_principal: impl Into<String>,
        next_epoch: u64,
        next_binding_expires_unix: i64,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        exact(previous, &meta.manifest)?;
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let next =
            meta.manifest
                .successor(next_owner_principal, next_epoch, next_binding_expires_unix)?;
        next.validate_runtime_lifetimes(unix_now())?;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Idempotent controller handoff/claim transition. Replaying the same
    /// transition id and payload returns the already-issued successor binding;
    /// reusing its id with different facts fails closed.
    pub async fn rotate_binding_idempotent(
        &self,
        previous: &SupervisorBinding,
        next_owner_principal: impl Into<String>,
        next_epoch: u64,
        next_binding_expires_unix: i64,
        transition_id: &str,
        payload_digest: &str,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        if meta
            .manifest
            .matches_transition(transition_id, payload_digest)?
        {
            return Ok(binding_of(&meta.manifest));
        }
        exact(previous, &meta.manifest)?;
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let mut next =
            meta.manifest
                .successor(next_owner_principal, next_epoch, next_binding_expires_unix)?;
        next.validate_runtime_lifetimes(unix_now())?;
        next.record_transition(transition_id, payload_digest)?;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// CAS-reclaim an expired daemon binding while retaining the live PTY.
    /// The exact stale nonce/epoch is accepted only as evidence for recovery;
    /// all mutation methods reject it until this operation issues a successor.
    pub async fn reclaim_expired_binding(
        &self,
        previous: &SupervisorBinding,
        next_owner_principal: impl Into<String>,
        next_epoch: u64,
        next_binding_expires_unix: i64,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        if !previous.matches(&meta.manifest) {
            return Err("supervisor binding mismatch".into());
        }
        if meta.manifest.binding_expires_unix > unix_now() {
            return Err("supervisor binding has not expired".into());
        }
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let next =
            meta.manifest
                .successor(next_owner_principal, next_epoch, next_binding_expires_unix)?;
        next.validate_runtime_lifetimes(unix_now())?;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Detach an exact active controller while preserving the host/spool. The
    /// successor nonce and epoch make all prior write/resize/terminate facts
    /// stale before any later claim can attach a new controller.
    pub async fn detach_binding(
        &self,
        previous: &SupervisorBinding,
        next_epoch: u64,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        exact(previous, &meta.manifest)?;
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let mut next = meta.manifest.successor(
            meta.manifest.owner_principal.clone(),
            next_epoch,
            meta.manifest.binding_expires_unix,
        )?;
        next.controller_attached = false;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Receipt-aware detach. A retry after a daemon crash returns the detached
    /// successor nonce instead of applying another epoch transition.
    pub async fn detach_idempotent(
        &self,
        previous: &SupervisorBinding,
        next_epoch: u64,
        transition_id: &str,
        payload_digest: &str,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        if meta
            .manifest
            .matches_transition(transition_id, payload_digest)?
        {
            return Ok(binding_of(&meta.manifest));
        }
        exact(previous, &meta.manifest)?;
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let mut next = meta.manifest.successor(
            meta.manifest.owner_principal.clone(),
            next_epoch,
            meta.manifest.binding_expires_unix,
        )?;
        next.controller_attached = false;
        next.record_transition(transition_id, payload_digest)?;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Claim only a durable detached manifest. The caller must provide the
    /// exact detached nonce/epoch; active controllers cannot be taken over.
    pub async fn claim_detached_binding(
        &self,
        previous: &SupervisorBinding,
        next_owner_principal: impl Into<String>,
        next_epoch: u64,
        next_binding_expires_unix: i64,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        exact_identity(previous, &meta.manifest)?;
        if meta.manifest.controller_attached {
            return Err("supervisor controller is still attached".into());
        }
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let next =
            meta.manifest
                .successor(next_owner_principal, next_epoch, next_binding_expires_unix)?;
        next.validate_runtime_lifetimes(unix_now())?;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Receipt-aware claim of a controller-free durable host. As with
    /// [`Self::claim_detached_binding`], an expired binding requires reclaim.
    pub async fn claim_idempotent(
        &self,
        previous: &SupervisorBinding,
        next_owner_principal: impl Into<String>,
        next_epoch: u64,
        next_binding_expires_unix: i64,
        transition_id: &str,
        payload_digest: &str,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        if meta
            .manifest
            .matches_transition(transition_id, payload_digest)?
        {
            return Ok(binding_of(&meta.manifest));
        }
        exact_identity(previous, &meta.manifest)?;
        if meta.manifest.controller_attached {
            return Err("supervisor controller is still attached".into());
        }
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let mut next =
            meta.manifest
                .successor(next_owner_principal, next_epoch, next_binding_expires_unix)?;
        next.validate_runtime_lifetimes(unix_now())?;
        next.record_transition(transition_id, payload_digest)?;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Receipt-aware reclaim of an expired binding, attached or detached.
    pub async fn reclaim_idempotent(
        &self,
        previous: &SupervisorBinding,
        next_owner_principal: impl Into<String>,
        next_epoch: u64,
        next_binding_expires_unix: i64,
        transition_id: &str,
        payload_digest: &str,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        if meta
            .manifest
            .matches_transition(transition_id, payload_digest)?
        {
            return Ok(binding_of(&meta.manifest));
        }
        if !previous.matches(&meta.manifest) {
            return Err("supervisor binding mismatch".into());
        }
        if meta.manifest.binding_expires_unix > unix_now() {
            return Err("supervisor binding has not expired".into());
        }
        rotate_epoch(previous.controller_epoch, next_epoch)?;
        let mut next =
            meta.manifest
                .successor(next_owner_principal, next_epoch, next_binding_expires_unix)?;
        next.validate_runtime_lifetimes(unix_now())?;
        next.record_transition(transition_id, payload_digest)?;
        meta.spool.rotate_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Receipt-aware exact renewal: owner and epoch stay fixed, capability
    /// expiry and nonce rotate atomically, and stale write facts are invalid.
    pub async fn renew_idempotent(
        &self,
        previous: &SupervisorBinding,
        next_binding_expires_unix: i64,
        transition_id: &str,
        payload_digest: &str,
    ) -> Result<SupervisorBinding, String> {
        let host = self.host(&previous.session_id).await?;
        let mut meta = host.for_transition().await?;
        if meta
            .manifest
            .matches_transition(transition_id, payload_digest)?
        {
            return Ok(binding_of(&meta.manifest));
        }
        exact(previous, &meta.manifest)?;
        let mut next = meta.manifest.successor(
            meta.manifest.owner_principal.clone(),
            meta.manifest.controller_epoch,
            next_binding_expires_unix,
        )?;
        next.validate_runtime_lifetimes(unix_now())?;
        next.record_transition(transition_id, payload_digest)?;
        meta.spool.renew_manifest(next.clone())?;
        meta.manifest = next.clone();
        Ok(binding_of(&next))
    }

    /// Sweep hard host expirations. Recheck under the per-host lock and keep
    /// failed or in-flight terminations visible to recovery.
    pub async fn sweep_expired(&self) -> usize {
        let hosts: Vec<_> = self
            .hosts
            .lock()
            .await
            .values()
            .flatten()
            .cloned()
            .collect();
        let mut confirmed = 0;
        for host in hosts {
            let Ok(mut meta) = Arc::clone(&host.meta).try_lock_owned() else {
                continue;
            };
            if meta.retired || meta.manifest.host_expires_unix > unix_now() {
                continue;
            }
            let id = meta.manifest.session_id.clone();
            let registry = Arc::clone(&self.hosts);
            let result = tokio::task::spawn_blocking(move || {
                host.host.terminate()?;
                retire(&registry, &mut meta);
                Ok::<(), String>(())
            })
            .await
            .map_err(|err| err.to_string())
            .and_then(|result| result);
            match result {
                Ok(()) => confirmed += 1,
                Err(err) => eprintln!("supervisor sweep: failed to terminate expired host {id} ({err}); retained for retry"),
            }
        }
        let root = self.root.clone();
        match tokio::task::spawn_blocking(move || OwnerSpool::collect_terminated_output(&root))
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("supervisor spool cleanup: {error}"),
            Err(error) => eprintln!("supervisor spool cleanup task: {error}"),
        }
        confirmed
    }

    /// Terminate a host exactly once.  The receipt survives removal from the
    /// in-memory map, so a lost daemon reply/restart can be retried only with
    /// the same exact binding and server-derived payload digest.
    pub async fn terminate_idempotent(
        &self,
        binding: &SupervisorBinding,
        transition_id: &str,
        payload_digest: &str,
    ) -> Result<(), String> {
        if let Ok(hosted) = self.host(&binding.session_id).await {
            if let Ok(mut meta) = hosted.active().await {
                exact(binding, &meta.manifest)?;
                let transition_id = transition_id.to_owned();
                let payload_digest = payload_digest.to_owned();
                let registry = Arc::clone(&self.hosts);
                return tokio::task::spawn_blocking(move || {
                    hosted.host.terminate()?;
                    // Keep the host tracked if persisting the receipt fails.
                    meta.spool
                        .record_termination(&transition_id, &payload_digest)?;
                    retire(&registry, &mut meta);
                    Ok(())
                })
                .await
                .map_err(|err| err.to_string())?;
            }
        }
        let receipt = OwnerSpool::termination_receipt(&self.root, &binding.session_id)?
            .ok_or("supervisor host unavailable")?;
        let matches_binding = receipt.session_id == binding.session_id
            && receipt.device_id == binding.device_id
            && receipt.workspace_id == binding.workspace_id
            && receipt.owner_principal == binding.owner_principal
            && receipt.host_nonce == binding.host_nonce
            && receipt.controller_epoch == binding.controller_epoch;
        if !matches_binding {
            return Err("supervisor termination binding mismatch".into());
        }
        if receipt.transition_id == transition_id && receipt.payload_digest == payload_digest {
            Ok(())
        } else if receipt.transition_id == transition_id {
            Err("supervisor termination id payload conflict".into())
        } else {
            Err("supervisor host already terminated".into())
        }
    }

    /// Compatibility helper for older in-process tests. Local IPC always uses
    /// [`Self::terminate_idempotent`] with a caller-specific transition id.
    pub async fn terminate(&self, binding: &SupervisorBinding) -> Result<(), String> {
        self.terminate_idempotent(binding, "legacy-in-process-terminate", "legacy")
            .await
    }
}

fn spawn_host(
    root: &Path,
    manifest: HostManifest,
    command: &PtyCommand,
    size: PtySize,
    io_mode: HostIoMode,
) -> Result<Hosted, String> {
    manifest.validate_runtime_lifetimes(unix_now())?;
    // Reserve the durable identity before launching any external side effect.
    // An existing claim (including a retired host) must never start a child.
    let spool = OwnerSpool::create(root, manifest.clone())?;
    let stderr_spool = matches!(io_mode, HostIoMode::StructuredPipes)
        .then(|| OwnerSpool::create_stderr(root, &manifest.session_id))
        .transpose()?;
    let host = match io_mode {
        HostIoMode::Pty => HostedHost::Pty(LiveHost::spawn(command, size)?),
        HostIoMode::StructuredPipes => {
            HostedHost::Structured(StructuredProcessHost::spawn(command, size)?)
        }
    };
    Ok(Hosted {
        meta: Arc::new(Mutex::new(HostMetadata {
            manifest,
            spool,
            stderr_spool,
            retired: false,
        })),
        input: Arc::default(),
        host,
    })
}

fn retire(registry: &HostRegistry, meta: &mut HostMetadata) {
    // Called with the host's metadata locked; operations that had already
    // cloned its Arc must still reject the retired generation.
    meta.retired = true;
    if let Err(error) = meta.spool.prune_output() {
        eprintln!("supervisor spool cleanup: {error}");
    }
    registry.blocking_lock().remove(&meta.manifest.session_id);
}

fn binding_of(manifest: &HostManifest) -> SupervisorBinding {
    SupervisorBinding {
        session_id: manifest.session_id.clone(),
        device_id: manifest.device_id.clone(),
        workspace_id: manifest.workspace_id.clone(),
        owner_principal: manifest.owner_principal.clone(),
        host_nonce: manifest.host_nonce.clone(),
        controller_epoch: manifest.controller_epoch,
    }
}
fn exact(binding: &SupervisorBinding, manifest: &HostManifest) -> Result<(), String> {
    exact_identity(binding, manifest)?;
    if !manifest.controller_attached {
        return Err("supervisor controller is detached".into());
    }
    Ok(())
}

fn exact_identity(binding: &SupervisorBinding, manifest: &HostManifest) -> Result<(), String> {
    let now = unix_now();
    if manifest.binding_expires_unix <= now {
        return Err("supervisor binding expired".into());
    }
    binding
        .matches(manifest)
        .then_some(())
        .ok_or_else(|| "supervisor binding mismatch".into())
}

fn rotate_epoch(current: u64, next: u64) -> Result<(), String> {
    let expected = current
        .checked_add(1)
        .ok_or("supervisor controller epoch overflow")?;
    if next != expected {
        return Err("supervisor controller epoch must advance exactly once".into());
    }
    Ok(())
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(i64::MAX)
}
fn status(host: &LiveHost) -> SupervisorStatus {
    SupervisorStatus {
        pid: host.handle.pid,
        process_birth_id: birth_witness(host.handle.pid),
        pending_output_bytes: host.pending_output_bytes(),
        pending_stdout_bytes: host.pending_output_bytes(),
        pending_stderr_bytes: 0,
        exited: child_has_exited(host.handle.pid, host.is_exited()),
    }
}

/// The durable child identity a restarted daemon compares against a PID.
///
/// This is deliberately the plain birth witness: an exited-but-unreaped
/// process still owns the identity it names, and losing that identity would
/// let a reused PID be mistaken for the original child.
fn birth_witness(pid: Option<u32>) -> Option<u64> {
    pid.and_then(|pid| ownmesh_ipc::process_birth_id(pid).ok().flatten())
}

/// Whether the hosted child has exited, as attested to the daemon.
///
/// #31: a child that exited but has not been reaped keeps its PID slot and
/// its kernel-recorded start time. `session_open` attests `exited == false`
/// before it publishes a durable `running` record, so a short-lived child that
/// finished during that handshake was published as `running` — and then the
/// close path, reading the same surviving identity, answered "authenticated
/// child is still alive, refusing PID-only termination" for a process that was
/// already gone. Folding the OS liveness answer in here keeps the attestation
/// from outliving the child.
///
/// A probe failure is never read as exited: every error stays an `Err` and
/// leaves the host's own view in charge. `Ok(None)` is not quite the same as
/// "the OS confirmed an exit", though, and the difference is worth naming
/// rather than papering over:
///
/// - Windows (`WaitForSingleObject` signalled, or `ERROR_INVALID_PARAMETER`)
///   and macOS (`SZOMB`, `ESRCH`/`ENOENT`) really do only report a genuine
///   exit or absence; access denial and short replies stay `Err`.
/// - Linux reads `/proc/<pid>/stat` and treats `NotFound` as absence, which
///   also covers `/proc` not being mounted, `hidepid`, and a mount-namespace
///   mismatch — and it reads state `Z` as exited, which a thread-group leader
///   that called `pthread_exit` while sibling threads run also reports.
///
/// Those Linux shapes are pre-existing: the plain birth witness returns
/// `Ok(None)` for the `NotFound` cases too, and `session.open` already
/// refuses a child it cannot identify, so they fail closed the same way with
/// or without this call. The genuinely new exposure is the `pthread_exit`
/// process, which is now attested exited while it is still serving.
fn child_has_exited(pid: Option<u32>, host_reports_exited: bool) -> bool {
    if host_reports_exited {
        return true;
    }
    matches!(
        pid.map(ownmesh_ipc::running_process_birth_id),
        Some(Ok(None))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Owner-only tempdir: `tempfile` respects the process umask, and the
    /// daemon custody attestation rejects group/world-writable ancestors, so
    /// tests pin mode 0700 to stay umask-independent.
    fn tempdir() -> std::io::Result<tempfile::TempDir> {
        let dir = tempfile::tempdir()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(dir)
    }
    #[tokio::test]
    async fn nonce_mismatch_cannot_reattach_or_terminate() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let manifest = HostManifest::new(
            "ses_sidecar",
            "dev",
            "ws",
            "client:remote:t:p",
            1,
            unix_now() + 60,
            unix_now() + 600,
        )
        .unwrap();
        let active_binding = state
            .spawn(
                manifest,
                PtyCommand {
                    program: if cfg!(windows) {
                        "cmd.exe".into()
                    } else {
                        "/bin/sh".into()
                    },
                    args: vec![],
                    cwd: None,
                    env: vec![],
                },
                PtySize::default(),
            )
            .await
            .unwrap();
        let mut forged_binding = active_binding.clone();
        forged_binding.host_nonce = "host_stale".into();
        assert!(state.reattach(&forged_binding).await.is_err());
        assert!(state.terminate(&forged_binding).await.is_err());
        state.terminate(&active_binding).await.unwrap();
    }

    #[tokio::test]
    async fn binding_expiry_preserves_host_for_cas_reclaim() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let original = state
            .spawn(
                HostManifest::new(
                    "ses_rotate",
                    "dev",
                    "ws",
                    "owner_a",
                    1,
                    unix_now() + 2,
                    unix_now() + 600,
                )
                .unwrap(),
                shell_command(),
                PtySize::default(),
            )
            .await
            .unwrap();
        let successor = state
            .rotate_binding(&original, "owner_b", 2, unix_now() + 2)
            .await
            .unwrap();
        assert_ne!(successor.host_nonce, original.host_nonce);
        assert!(state.reattach(&original).await.is_err());
        state.reattach(&successor).await.unwrap();
        assert!(state
            .rotate_binding(&successor, "owner_b", 4, unix_now() + 60)
            .await
            .is_err());
        let pid_before_expiry = state.reattach(&successor).await.unwrap().pid;
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(state.write(&successor, b"nope").await.is_err());
        assert_eq!(state.sweep_expired().await, 0);
        let reclaimed = state
            .reclaim_expired_binding(&successor, "owner_c", 3, unix_now() + 60)
            .await
            .unwrap();
        assert_eq!(
            state.reattach(&reclaimed).await.unwrap().pid,
            pid_before_expiry
        );
        state.terminate(&reclaimed).await.unwrap();
    }

    /// P0-A review: `host_live` is the authoritative liveness probe used by
    /// daemon transition recovery — a tracked host reports live; a host that
    /// was never spawned reports dead; a terminated host reports dead.
    #[tokio::test]
    async fn host_live_reflects_spawn_and_termination() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        assert!(!state.host_live("ses_never").await);
        let binding = state
            .spawn(
                HostManifest::new(
                    "ses_probe",
                    "dev",
                    "ws",
                    "owner",
                    1,
                    unix_now() + 60,
                    unix_now() + 600,
                )
                .unwrap(),
                shell_command(),
                PtySize::default(),
            )
            .await
            .unwrap();
        assert!(state.host_live("ses_probe").await);
        assert!(!state.host_live("ses_other").await);
        state.terminate(&binding).await.unwrap();
        assert!(
            !state.host_live("ses_probe").await,
            "a terminated host must no longer be reported live"
        );
    }

    /// P0-A review: `sweep_expired` confirms termination before untracking an
    /// expired host — the count is the number of hosts confirmed dead, and
    /// `host_live` reflects the authoritative registry afterwards.
    #[tokio::test]
    async fn sweep_expired_terminates_and_untracks_expired_host() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let binding = state
            .spawn(
                HostManifest::new(
                    "ses_swept",
                    "dev",
                    "ws",
                    "owner",
                    1,
                    unix_now() + 1,
                    unix_now() + 2,
                )
                .unwrap(),
                shell_command(),
                PtySize::default(),
            )
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert!(state.host_live("ses_swept").await);
        assert_eq!(state.sweep_expired().await, 1);
        assert!(
            !state.host_live("ses_swept").await,
            "sweep removal is the authoritative 'sidecar is dead' signal"
        );
        assert_eq!(
            state.sweep_expired().await,
            0,
            "a second sweep has nothing left to terminate"
        );
        let _ = binding;
    }

    #[tokio::test]
    async fn past_and_oversized_lifetime_are_refused_before_spawn() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let now = unix_now();
        let past =
            HostManifest::new("ses_past", "dev", "ws", "owner", 1, now - 1, now + 60).unwrap();
        assert!(state
            .spawn(past, shell_command(), PtySize::default())
            .await
            .is_err());
        let huge =
            HostManifest::new("ses_huge", "dev", "ws", "owner", 1, now + 60, now + 86_401).unwrap();
        assert!(state
            .spawn(huge, shell_command(), PtySize::default())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn transition_id_replay_is_idempotent_and_conflicts_on_payload_reuse() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let binding = state
            .spawn(
                HostManifest::new(
                    "ses_transition",
                    "dev",
                    "ws",
                    "owner_a",
                    1,
                    unix_now() + 60,
                    unix_now() + 600,
                )
                .unwrap(),
                shell_command(),
                PtySize::default(),
            )
            .await
            .unwrap();
        let first = state
            .rotate_binding_idempotent(&binding, "owner_b", 2, unix_now() + 60, "tr_1", "digest_a")
            .await
            .unwrap();
        let replay = state
            .rotate_binding_idempotent(&binding, "owner_b", 2, unix_now() + 60, "tr_1", "digest_a")
            .await
            .unwrap();
        assert_eq!(first, replay);
        assert!(state
            .rotate_binding_idempotent(&binding, "owner_b", 2, unix_now() + 60, "tr_1", "digest_b")
            .await
            .is_err());
        state.terminate(&first).await.unwrap();
    }

    #[tokio::test]
    async fn structured_transition_preserves_shared_io_mode() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let mut manifest = HostManifest::new(
            "ses_structured_transition",
            "dev",
            "ws",
            "owner_a",
            1,
            unix_now() + 60,
            unix_now() + 600,
        )
        .unwrap();
        manifest.io_mode = HostIoMode::StructuredPipes;
        let binding = state
            .spawn_with_io(
                manifest,
                shell_command(),
                PtySize::default(),
                HostIoMode::StructuredPipes,
            )
            .await
            .unwrap();
        let successor = state
            .rotate_binding(&binding, "owner_b", 2, unix_now() + 60)
            .await
            .unwrap();
        let primary = OwnerSpool::open(root.path(), "ses_structured_transition").unwrap();
        let stderr = OwnerSpool::create_stderr(root.path(), "ses_structured_transition").unwrap();
        assert_eq!(primary.manifest(), stderr.manifest());
        assert_eq!(primary.manifest().io_mode, HostIoMode::StructuredPipes);
        // `cmd.exe` may already have exited on Windows; state cleanup remains
        // best effort for a naturally exited structured child.
        let _ = state.terminate(&successor).await;
    }

    #[tokio::test]
    async fn detach_claim_and_renew_are_exact_and_idempotent() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let active = state
            .spawn(
                HostManifest::new(
                    "ses_lifecycle",
                    "dev",
                    "ws",
                    "owner_a",
                    1,
                    unix_now() + 60,
                    unix_now() + 600,
                )
                .unwrap(),
                shell_command(),
                PtySize::default(),
            )
            .await
            .unwrap();
        let detached = state
            .detach_idempotent(&active, 2, "tr_detach", "d_detach")
            .await
            .unwrap();
        assert!(state.write(&detached, b"no").await.is_err());
        assert_eq!(
            detached,
            state
                .detach_idempotent(&active, 2, "tr_detach", "d_detach")
                .await
                .unwrap()
        );
        let claimed = state
            .claim_idempotent(
                &detached,
                "owner_b",
                3,
                unix_now() + 60,
                "tr_claim",
                "d_claim",
            )
            .await
            .unwrap();
        let renewed = state
            .renew_idempotent(&claimed, unix_now() + 60, "tr_renew", "d_renew")
            .await
            .unwrap();
        assert_ne!(renewed.host_nonce, claimed.host_nonce);
        assert!(state.write(&claimed, b"stale").await.is_err());
        assert_eq!(
            renewed,
            state
                .renew_idempotent(&claimed, unix_now() + 60, "tr_renew", "d_renew")
                .await
                .unwrap()
        );
        state.terminate(&renewed).await.unwrap();
    }

    #[tokio::test]
    async fn terminate_receipt_survives_reply_loss_and_rejects_stale_or_conflicting_replay() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let binding = state
            .spawn(
                HostManifest::new(
                    "ses_terminal",
                    "dev",
                    "ws",
                    "owner_a",
                    1,
                    unix_now() + 60,
                    unix_now() + 600,
                )
                .unwrap(),
                shell_command(),
                PtySize::default(),
            )
            .await
            .unwrap();
        state
            .terminate_idempotent(&binding, "tr_terminate", "digest_terminal")
            .await
            .unwrap();
        // This is the reply-loss/restart path: the in-memory host is gone but
        // the owner-only tombstone returns the same success exactly once.
        state
            .terminate_idempotent(&binding, "tr_terminate", "digest_terminal")
            .await
            .unwrap();
        assert!(state
            .terminate_idempotent(&binding, "tr_terminate", "other_digest")
            .await
            .is_err());
        let mut stale_binding = binding.clone();
        stale_binding.host_nonce = "host_stale".into();
        assert!(state
            .terminate_idempotent(&stale_binding, "tr_terminate", "digest_terminal")
            .await
            .is_err());
    }

    /// Regression for #152: a completed structured child must be observable as
    /// exited through supervisor status, not reported live until TTL sweep.
    #[tokio::test]
    async fn supervisor_status_observes_a_terminal_structured_child() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let mut manifest = HostManifest::new(
            "ses_structured_exit",
            "dev",
            "ws",
            "owner_a",
            1,
            unix_now() + 60,
            unix_now() + 600,
        )
        .unwrap();
        manifest.io_mode = HostIoMode::StructuredPipes;
        let command = if cfg!(windows) {
            PtyCommand {
                program: "cmd.exe".into(),
                args: vec!["/C".into(), "echo done & echo oops 1>&2".into()],
                cwd: None,
                env: vec![],
            }
        } else {
            PtyCommand {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), "printf done; printf oops >&2; exit 0".into()],
                cwd: None,
                env: vec![],
            }
        };
        let binding = state
            .spawn_with_io(
                manifest,
                command,
                PtySize::default(),
                HostIoMode::StructuredPipes,
            )
            .await
            .unwrap();

        let mut observed = false;
        for _ in 0..200 {
            if state.reattach(&binding).await.unwrap().exited {
                observed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(
            observed,
            "supervisor status never reported the completed structured child as exited"
        );
        let _ = state.terminate(&binding).await;
    }

    fn shell_command() -> PtyCommand {
        PtyCommand {
            program: if cfg!(windows) {
                "cmd.exe".into()
            } else {
                "/bin/sh".into()
            },
            args: vec![],
            cwd: None,
            env: vec![],
        }
    }

    /// #31: an exited-but-unreaped child keeps its PID slot and its
    /// kernel-recorded start time, so the birth witness alone still finds it.
    /// The supervisor must not turn that surviving identity into "the child is
    /// alive": that is what published a durable `running` record for a process
    /// that had already finished, and then made `close` answer "authenticated
    /// child is still alive, refusing PID-only termination" for it.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_unreaped_child_is_attested_as_exited() {
        let truth = ["/bin/true", "/usr/bin/true"]
            .into_iter()
            .find(|candidate| Path::new(candidate).is_file())
            .expect("a stock true executable must exist");
        let mut child = std::process::Command::new(truth)
            .spawn()
            .expect("spawn the fixture child");
        let pid = child.id();
        // Deliberately do NOT reap: wait for the kernel to publish state `Z`.
        let mut state = String::new();
        for _ in 0..200 {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if let Some(end) = stat.rfind(')') {
                state = stat
                    .get(end + 2..)
                    .and_then(|rest| rest.split_whitespace().next())
                    .unwrap_or_default()
                    .to_owned();
            }
            if state == "Z" {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(state, "Z", "the fixture child must be an unreaped corpse");
        // The durable identity survives, which is what PID-reuse protection
        // needs...
        assert!(
            birth_witness(Some(pid)).is_some(),
            "the birth witness must still name the corpse"
        );
        // ...but the daemon must not be told the child is still running.
        assert!(
            child_has_exited(Some(pid), false),
            "an unreaped corpse must attest as exited"
        );
        child.wait().expect("reap the fixture child");
    }

    /// The fail-closed half of the same contract: a genuinely live child is
    /// never attested as exited, and the host's own view still wins when it
    /// already knows the child is gone.
    #[test]
    fn a_live_child_is_never_attested_as_exited() {
        let mut child = if cfg!(windows) {
            let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
            std::process::Command::new(format!("{root}\\System32\\PING.EXE"))
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn ping")
        } else {
            let sleep = ["/bin/sleep", "/usr/bin/sleep"]
                .into_iter()
                .find(|candidate| Path::new(candidate).is_file())
                .expect("a stock sleep executable must exist");
            std::process::Command::new(sleep)
                .arg("30")
                .spawn()
                .expect("spawn sleep")
        };
        let pid = child.id();
        assert!(
            !child_has_exited(Some(pid), false),
            "a running child must not be attested as exited"
        );
        assert!(
            child_has_exited(Some(pid), true),
            "the host's own exit observation stays authoritative"
        );
        child.kill().expect("kill the fixture child");
        child.wait().expect("reap the fixture child");
    }

    /// The same contract at the boundary the daemon actually reads:
    /// `reattach` is the status `session.open` checks before it publishes a
    /// durable `running` record.
    ///
    /// The structured child exits immediately but leaves a descendant holding
    /// its stdout/stderr pipes open, so neither stream reaches EOF.
    /// `StructuredProcessHost::is_exited` requires stream EOF *and* a reaped
    /// child, and short-circuits on the first — so the child is never reaped
    /// and stays an unreaped corpse whose surviving birth witness reads as
    /// "still alive". That is the shape #31 reported: the session host still
    /// running, its attested child in state `Z`, and the session pinned as
    /// `running` with close refusing to reconcile it.
    ///
    /// Structured pipes are a generic stdio transport, which is where this was
    /// first seen.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_child_that_exits_behind_held_pipes_attests_as_exited() {
        let root = tempdir().unwrap();
        let state = SupervisorState::new(root.path());
        let binding = state
            .spawn_with_io(
                HostManifest::new(
                    "ses_shortlived",
                    "dev",
                    "ws",
                    "owner",
                    1,
                    unix_now() + 60,
                    unix_now() + 600,
                )
                .unwrap(),
                PtyCommand {
                    program: "/bin/sh".into(),
                    args: vec!["-c".into(), "sleep 30 & exit 0".into()],
                    cwd: None,
                    env: vec![],
                },
                PtySize::default(),
                HostIoMode::StructuredPipes,
            )
            .await
            .unwrap();
        // Barrier at the attestation boundary: poll the exact status the
        // daemon reads, bounded so a hang fails loudly instead of spinning.
        let mut status = state.reattach(&binding).await.unwrap();
        for _ in 0..200 {
            if status.exited {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            status = state.reattach(&binding).await.unwrap();
        }
        assert!(
            status.exited,
            "a finished child must attest as exited: {status:?}"
        );
        // Identity is still published so a later reconciliation can tell this
        // child apart from a reused PID.
        assert!(status.pid.is_some(), "the attested PID must survive");
        let _ = state.terminate(&binding).await;
    }
}
