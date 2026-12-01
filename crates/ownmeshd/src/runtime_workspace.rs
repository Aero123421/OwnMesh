//! Device-local workspace custody for [`DaemonRuntime`]: the registry handlers
//! and the local-policy gates on what may enter or leave a workspace.
//!
//! Split out of `runtime.rs` so the workspace registry — a self-contained CRUD
//! surface over `workspaces.json` — is reviewable without scrolling the
//! multi-thousand-line daemon impl. Every registry mutation passes the local
//! policy gate, every new root passes [`admit_workspace_root`], and every
//! transfer handler that touches workspace bytes passes
//! [`DaemonRuntime::gate_transfer_end`].
//!
//! This is a child module of `runtime`, so it reaches `DaemonRuntime`'s private
//! state directly. Handlers are `pub(super)` because the dispatch table lives in
//! the parent.

use super::runtime_sandbox::ProtectedTrees;
use super::{
    canonicalize_principal_key, is_remote_runtime_principal, parse_params, sensitive_path_tags,
    sha256_hex, DaemonRuntime, TransferAuthority, TransferBinding, WorkspaceEntry,
};
use ownmesh_ipc::{app_error, ClientIdentity, IpcError, IpcResult};
use ownmesh_policy::{is_execution_trap_path, Decision, OperationFacts};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

#[cfg(test)]
#[path = "runtime_boundary_tests.rs"]
mod boundary_tests;

fn is_default_workspace_id(id: &str) -> bool {
    id == "ws_default" || id == "default"
}

fn policy_denied(message: impl Into<String>) -> IpcError {
    IpcError::Remote {
        code: app_error::POLICY_DENIED,
        message: message.into(),
    }
}

/// Admit `raw` as a workspace root, or refuse it fail-closed.
///
/// A registered root becomes the custody boundary for filesystem, git, and
/// command tools, so it must be an absolute, already existing, real directory
/// (no `.`/`..` segments, final component not a symlink) that is not a
/// filesystem root and exposes no `$HOME`, credential store, or OwnMesh
/// state, checked on both the given and the resolved path by
/// [`ProtectedTrees`]. Nothing is created on the caller's behalf.
pub(super) fn admit_workspace_root(raw: &str, protected: &ProtectedTrees) -> IpcResult<PathBuf> {
    let root = PathBuf::from(raw.trim());
    if !root.is_absolute() {
        return Err(IpcError::Remote {
            code: app_error::INVALID_PARAMS,
            message: "workspace path must be absolute".into(),
        });
    }
    if root
        .components()
        .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(IpcError::Remote {
            code: app_error::INVALID_PARAMS,
            message: "workspace path must not contain . or .. segments".into(),
        });
    }
    if root.parent().is_none() {
        return Err(policy_denied(
            "a filesystem root cannot be registered as a workspace",
        ));
    }
    if protected.rejects(&root) {
        return Err(policy_denied(
            "workspace root would expose $HOME, a credential store, or OwnMesh state",
        ));
    }
    let metadata = std::fs::symlink_metadata(&root).map_err(|_| IpcError::Remote {
        code: app_error::INVALID_PARAMS,
        message: "workspace path must be an existing directory".into(),
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(IpcError::Remote {
            code: app_error::INVALID_PARAMS,
            message: "workspace path must be a directory, not a symlink or file".into(),
        });
    }
    // `rejects` also vetted the resolved form; a symlinked ancestor that
    // resolves to a filesystem root is refused here.
    let resolved = std::fs::canonicalize(&root).map_err(|error| IpcError::Remote {
        code: app_error::INVALID_PARAMS,
        message: format!("workspace path cannot be resolved: {error}"),
    })?;
    if resolved.parent().is_none() {
        return Err(policy_denied(
            "a filesystem root cannot be registered as a workspace",
        ));
    }
    Ok(root)
}

impl DaemonRuntime {
    pub(super) fn protected_trees(&self) -> ProtectedTrees {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        ProtectedTrees::new(&self.paths, home.as_deref())
    }

    /// Local policy gate for registry mutations.
    ///
    /// A workspace widens (or reshapes) the device's writable custody, so the
    /// mutation is evaluated as `filesystem.write` on the absolute root. `Deny`
    /// (for example a read-only custom policy) refuses every caller. `Ask` is
    /// refused for remote principals: registry changes carry no exact-action
    /// approval record, so a remote caller cannot obtain the confirmation the
    /// policy requires (remote MCP delegation does not apply either). Local
    /// IPC callers are the device owner's own processes and proceed; a call
    /// carrying a remote operation binding counts as remote whatever its key.
    fn gate_workspace_mutation(
        &mut self,
        method: &str,
        root: &Path,
        client: &ClientIdentity,
    ) -> IpcResult<()> {
        let principal = canonicalize_principal_key(client.principal_key());
        let facts = OperationFacts {
            capability: "filesystem.write".into(),
            kind: "workspace".into(),
            path: Some(root.to_string_lossy().into_owned()),
            workspace_relative: false,
            ..Default::default()
        };
        let verdict = self.evaluate(&facts, &principal);
        let remote =
            is_remote_runtime_principal(&principal) || self.active_remote_operation_id.is_some();
        let refusal = match verdict.decision {
            Decision::Deny => Some(format!("policy denied: {}", verdict.reason)),
            Decision::Ask if remote => Some(format!(
                "policy denied: {}; remote workspace registry changes require local confirmation",
                verdict.reason
            )),
            Decision::Allow | Decision::Ask => None,
        };
        let Some(reason) = refusal else {
            return Ok(());
        };
        self.append_audit(
            "operation.denied",
            Some(method),
            None,
            Some("deny"),
            format!("{reason} principal={}", client.client_name),
        );
        Err(policy_denied(reason))
    }

    /// Local policy for the `role` end of a transfer: `filesystem.read` of the
    /// source or `filesystem.write` of the destination (any role other than
    /// `source`). `None` (status, cancel) touches no workspace bytes.
    ///
    /// A transfer runs on a control-plane ticket and has no local approval
    /// step, so the confirmations every restricted preset requires for
    /// credential-like paths and execution traps (`.git/**`, `Makefile`,
    /// `.envrc`, ...) can never be obtained here: those paths are refused under
    /// every preset, even with a valid ticket. Otherwise a `Deny` (for example
    /// a read-only policy refusing writes) refuses the transfer, and a generic
    /// `Ask` is satisfied by the ticket's control-plane approval.
    pub(super) fn gate_transfer_end(
        &mut self,
        binding: &TransferBinding,
        role: Option<&str>,
        authority: &TransferAuthority,
    ) -> IpcResult<()> {
        binding.validate().map_err(Self::transfer_error)?;
        let Some(role) = role else {
            return Ok(());
        };
        let write = role != "source";
        let (capability, workspace_id, path) = if write {
            (
                "filesystem.write",
                &binding.destination_workspace_id,
                &binding.destination_relative_path,
            )
        } else {
            (
                "filesystem.read",
                &binding.source_workspace_id,
                &binding.source_relative_path,
            )
        };
        let tags = sensitive_path_tags(path, write);
        let refusal = if write && is_execution_trap_path(path) {
            Some(format!("transfer {role} is an execution-trap path"))
        } else if !tags.is_empty() {
            Some(format!("transfer {role} is a credential-like path"))
        } else {
            let facts = OperationFacts {
                capability: capability.into(),
                kind: "file".into(),
                path: Some(path.clone()),
                workspace_relative: true,
                workspace_id: Some(workspace_id.clone()),
                tags,
                ..Default::default()
            };
            let principal = format!(
                "client:remote:{}:{}",
                authority.tenant_id, authority.principal_id
            );
            let verdict = self.evaluate(&facts, &canonicalize_principal_key(&principal));
            (verdict.decision == Decision::Deny).then_some(verdict.reason)
        };
        let Some(reason) = refusal else {
            return Ok(());
        };
        self.append_audit(
            "operation.denied",
            Some(capability),
            Some(&authority.operation_id),
            Some("deny"),
            format!("transfer {role}: {reason}"),
        );
        Err(policy_denied(format!("policy denied: {reason}")))
    }

    pub(super) fn handle_workspace_list(&self, _client: &ClientIdentity) -> IpcResult<Value> {
        let mut workspaces: Vec<Value> = self
            .workspaces
            .iter()
            .map(|w| {
                json!({
                    "id": w.id,
                    "root": w.root.to_string_lossy(),
                    "label": w.label,
                    "generation": w.generation,
                    "activation_state": "device_local",
                })
            })
            .collect();
        workspaces.sort_by(|a, b| {
            a["id"]
                .as_str()
                .unwrap_or("")
                .cmp(b["id"].as_str().unwrap_or(""))
        });
        Ok(json!({
            "workspaces": workspaces,
            "count": workspaces.len(),
            "workspace_root_enforcement": self.enforce_workspace,
            "enforce_workspace": self.enforce_workspace,
            "workspace_root_enforcement_note":
                "Independent of access_preset. When true, filesystem and command tools require a registered workspace. Full Access still allows an explicitly permitted absolute path only with workspace_id: null.",
        }))
    }

    pub(super) fn handle_workspace_show(&self, params: Option<Value>) -> IpcResult<Value> {
        #[derive(Deserialize)]
        struct P {
            id: String,
        }
        let p: P = parse_params(params)?;
        let id = p.id.trim();
        let entry = self
            .workspaces
            .iter()
            .find(|w| w.id == id || (id == "default" && w.id == "ws_default"))
            .ok_or_else(|| IpcError::Remote {
                code: app_error::INVALID_PARAMS,
                message: format!("unknown workspace_id: {id}"),
            })?;
        Ok(json!({
            "id": entry.id,
            "root": entry.root.to_string_lossy(),
            "label": entry.label,
            "exists": entry.root.exists(),
            "generation": entry.generation,
            "activation_state": "device_local",
            "sandbox_root_eligible":
                super::runtime_sandbox::sandbox_root_eligible(&self.paths, &entry.root),
        }))
    }

    pub(super) fn handle_workspace_add(
        &mut self,
        params: Option<Value>,
        client: &ClientIdentity,
    ) -> IpcResult<Value> {
        #[derive(Deserialize)]
        struct P {
            path: String,
            #[serde(default)]
            id: Option<String>,
            #[serde(default)]
            label: Option<String>,
        }
        let p: P = parse_params(params)?;
        let root = admit_workspace_root(&p.path, &self.protected_trees())?;
        let id = if let Some(raw) = p.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            raw.to_owned()
        } else {
            // Deterministic short id from canonical path bytes (ws_ + 12 hex).
            let key = root.to_string_lossy().to_ascii_lowercase();
            let digest = sha256_hex(key.as_bytes());
            format!("ws_{}", &digest[..12])
        };
        // `add` only creates: it must never re-point the default workspace or
        // any registered id (use `workspace.update`, which keeps ws_default
        // pinned).
        if is_default_workspace_id(&id) {
            return Err(IpcError::Remote {
                code: app_error::CONFLICT,
                message: "ws_default cannot be added or overwritten".into(),
            });
        }
        if self.workspaces.iter().any(|w| w.id == id) {
            return Err(IpcError::Remote {
                code: app_error::CONFLICT,
                message: format!("workspace {id} is already registered; use workspace.update"),
            });
        }
        self.gate_workspace_mutation("workspace.add", &root, client)?;
        let entry = WorkspaceEntry {
            id,
            root,
            label: p.label,
            generation: String::new(),
        };
        let stored = self.upsert_workspace(entry)?;
        // #146: publish the new registry generation incrementally so the
        // control plane can activate the workspace without a reconnect.
        self.notify_workspace_registry_changed();
        self.append_audit(
            "workspace.add",
            Some("workspace.add"),
            Some(stored.id.as_str()),
            Some("ok"),
            format!(
                "root={} principal={}",
                stored.root.display(),
                client.client_name
            ),
        );
        Ok(json!({
            "id": stored.id,
            "root": stored.root.to_string_lossy(),
            "label": stored.label,
            "created": true,
            "generation": stored.generation,
            "activation_state": "device_local",
        }))
    }

    pub(super) fn handle_workspace_update(
        &mut self,
        params: Option<Value>,
        client: &ClientIdentity,
    ) -> IpcResult<Value> {
        #[derive(Deserialize)]
        struct P {
            id: String,
            #[serde(default)]
            label: Option<String>,
            #[serde(default)]
            path: Option<String>,
        }
        let p: P = parse_params(params)?;
        let id = p.id.trim().to_owned();
        if is_default_workspace_id(&id)
            && p.path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some()
        {
            return Err(IpcError::Remote {
                code: app_error::INVALID_PARAMS,
                message: "ws_default root cannot be relocated".into(),
            });
        }
        let idx = self
            .workspaces
            .iter()
            .position(|w| w.id == id || (id == "default" && w.id == "ws_default"))
            .ok_or_else(|| IpcError::Remote {
                code: app_error::INVALID_PARAMS,
                message: format!("unknown workspace_id: {id}"),
            })?;
        let new_root = match p.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(path) => Some(admit_workspace_root(path, &self.protected_trees())?),
            None => None,
        };
        let gated_root = new_root
            .clone()
            .unwrap_or_else(|| self.workspaces[idx].root.clone());
        self.gate_workspace_mutation("workspace.update", &gated_root, client)?;
        let previous = self.workspaces.clone();
        if let Some(root) = new_root {
            if self.workspaces[idx].root != root {
                self.workspaces[idx].root = root;
                self.workspaces[idx].generation = super::new_workspace_generation();
            }
        }
        if let Some(label) = p.label {
            let label = label.trim().to_owned();
            self.workspaces[idx].label = if label.is_empty() { None } else { Some(label) };
        }
        if let Err(err) = self.persist_workspaces() {
            self.workspaces = previous;
            return Err(err);
        }
        // #146: a root change regenerates the generation — publish it.
        self.notify_workspace_registry_changed();
        let stored = self.workspaces[idx].clone();
        self.append_audit(
            "workspace.update",
            Some("workspace.update"),
            Some(stored.id.as_str()),
            Some("ok"),
            format!(
                "root={} principal={}",
                stored.root.display(),
                client.client_name
            ),
        );
        Ok(json!({
            "id": stored.id,
            "root": stored.root.to_string_lossy(),
            "label": stored.label,
            "updated": true,
            "generation": stored.generation,
            "activation_state": "device_local",
        }))
    }

    pub(super) fn handle_workspace_remove(
        &mut self,
        params: Option<Value>,
        client: &ClientIdentity,
    ) -> IpcResult<Value> {
        #[derive(Deserialize)]
        struct P {
            id: String,
        }
        let p: P = parse_params(params)?;
        let id = p.id.trim();
        if is_default_workspace_id(id) {
            return Err(IpcError::Remote {
                code: app_error::INVALID_PARAMS,
                message: "ws_default cannot be removed".into(),
            });
        }
        let root = self
            .workspaces
            .iter()
            .find(|w| w.id == id)
            .map(|w| w.root.clone())
            .ok_or_else(|| IpcError::Remote {
                code: app_error::INVALID_PARAMS,
                message: format!("unknown workspace_id: {id}"),
            })?;
        self.gate_workspace_mutation("workspace.remove", &root, client)?;
        let previous = self.workspaces.clone();
        self.workspaces.retain(|w| w.id != id);
        if let Err(err) = self.persist_workspaces() {
            self.workspaces = previous;
            return Err(err);
        }
        // #146: removal must deactivate the workspace on the control plane.
        self.notify_workspace_registry_changed();
        self.append_audit(
            "workspace.remove",
            Some("workspace.remove"),
            Some(id),
            Some("ok"),
            format!("removed principal={}", client.client_name),
        );
        Ok(json!({
            "id": id,
            "removed": true,
        }))
    }
}
