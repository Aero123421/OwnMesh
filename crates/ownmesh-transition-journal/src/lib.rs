//! Owner-only durable intent journal for sidecar controller transitions.
//!
//! A record is written before the sidecar mutation, updated with the returned
//! binding, then cleared only after the `SessionManager` persistence succeeds.
//! The next daemon can enumerate an `intent`/`applied` entry and retry its
//! idempotent transition without inventing a second host generation.
//!
//! The typed model and its validation live here (not in the daemon) so the
//! read-only `ownmesh doctor` observation performs *exactly* the same
//! validation as the daemon's loader: a journal the daemon would refuse to
//! open is never reported healthy by a diagnostic (P1-F).

#![allow(dead_code)] // persistence APIs are wired by the daemon runtime slice

use ownmesh_ipc::{
    atomic_write_owner_only, prepare_owner_only_state_dir, read_owner_only_file_bounded,
};
use ownmesh_session::SidecarHostBinding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const VERSION: u32 = 1;
const MAX_BYTES: usize = 256 * 1024;
const MAX_ENTRIES: usize = 64;
const FILE: &str = "session-transition-journal.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionPhase {
    Intent,
    Applied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionKind {
    Detach,
    Claim,
    Give,
    Renew,
    Reclaim,
    Close,
    Terminate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionTarget {
    pub principal: String,
    pub controller_epoch: u64,
    pub binding_expires_unix: i64,
    pub controller_attached: bool,
    /// Exact opaque controller lease id the handler minted for the target
    /// seat. Recovery restores the *full* controller mutation from the
    /// journal (principal + epoch + lease id + expiry + attached state), so
    /// a crash between the supervisor mutation and the `SessionManager`
    /// commit cannot leave a stale controller authorized against a
    /// successor's sidecar binding (P0-A review, crash window). For
    /// `detach` this is the released seat's lease id (no successor lease);
    /// for terminal transitions it is the closed seat's lease id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    /// A terminal transition has no successor binding: recovery must first
    /// replay the sidecar tombstone then persist the terminal session state.
    #[serde(default)]
    pub terminal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionRecord {
    pub transition_id: String,
    pub kind: TransitionKind,
    pub phase: TransitionPhase,
    pub session_id: String,
    pub device_id: String,
    pub workspace_id: String,
    pub authenticated_principal: String,
    pub old_binding: SidecarHostBinding,
    pub target: TransitionTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_binding: Option<SidecarHostBinding>,
    pub created_unix: i64,
    pub expires_unix: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Disk {
    version: u32,
    entries: BTreeMap<String, TransitionRecord>,
}

/// A validated, immutable view of a transition journal on disk (read-only).
#[derive(Debug)]
pub struct ParsedJournal {
    pub entries: Vec<TransitionRecord>,
}

impl ParsedJournal {
    /// Records still present in the journal (pending resolution/cleanup).
    #[must_use]
    pub fn pending(&self) -> &[TransitionRecord] {
        &self.entries
    }
}

/// Parse and fully validate a transition journal file, read-only.
///
/// Mirrors every check the daemon's [`SessionTransitionJournal::open`]
/// performs — version, entry cap, map-key/record-id agreement, and per-record
/// invariants (identifier shape, epoch/expiry bounds, host-expiry coverage,
/// binding fields, phase consistency, unknown-field rejection) — without any
/// filesystem side effect. A journal that returns `Err` here is a journal the
/// daemon would refuse to open; diagnostics must not report it healthy.
///
/// # Errors
///
/// Returns the first validation failure (parse error, version mismatch, entry
/// cap, key/id mismatch, or a per-record invariant violation).
pub fn parse_and_validate(bytes: &[u8]) -> Result<ParsedJournal, String> {
    let disk: Disk =
        serde_json::from_slice(bytes).map_err(|e| format!("parse transition journal: {e}"))?;
    if disk.version != VERSION {
        return Err(format!(
            "invalid transition journal version (expected {VERSION}, got {})",
            disk.version
        ));
    }
    if disk.entries.len() > MAX_ENTRIES {
        return Err(format!(
            "transition journal entry cap exceeded ({}/{MAX_ENTRIES})",
            disk.entries.len()
        ));
    }
    let mut entries = Vec::with_capacity(disk.entries.len());
    for (id, record) in disk.entries {
        if id != record.transition_id {
            return Err(format!(
                "transition journal key/id mismatch ({id} != {})",
                record.transition_id
            ));
        }
        validate(&record)?;
        entries.push(record);
    }
    Ok(ParsedJournal { entries })
}

/// Bounded durable transition journal rooted in a custody-attested directory.
pub struct SessionTransitionJournal {
    dir: PathBuf,
    entries: BTreeMap<String, TransitionRecord>,
}

impl SessionTransitionJournal {
    /// # Errors
    ///
    /// Returns an error when the journal directory cannot be prepared or the
    /// existing journal file fails bounded read or full validation.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        prepare_owner_only_state_dir(&dir)
            .map_err(|e| format!("prepare transition journal: {e}"))?;
        let path = dir.join(FILE);
        if !path.exists() {
            return Ok(Self {
                dir,
                entries: BTreeMap::new(),
            });
        }
        let bytes = read_owner_only_file_bounded(&path, MAX_BYTES)
            .map_err(|e| format!("read transition journal: {e}"))?;
        let parsed = parse_and_validate(&bytes)?;
        let entries = parsed
            .entries
            .into_iter()
            .map(|record| (record.transition_id.clone(), record))
            .collect();
        Ok(Self { dir, entries })
    }

    /// # Errors
    ///
    /// Returns an error on id reuse conflicts, entry-cap exhaustion, or a
    /// persist failure. The in-memory entry is rolled back on persist
    /// failure so the durable file stays authoritative: a non-durable intent
    /// must never be left behind for supervisor bootstrap recovery to
    /// execute (P0-A review).
    pub fn begin(&mut self, record: TransitionRecord) -> Result<TransitionRecord, String> {
        validate(&record)?;
        match self.entries.get(&record.transition_id) {
            Some(existing) if existing == &record => Ok(existing.clone()),
            Some(_) => Err("transition journal id reuse conflict".into()),
            None => {
                if self.entries.len() >= MAX_ENTRIES {
                    return Err("transition journal entry cap reached".into());
                }
                self.entries
                    .insert(record.transition_id.clone(), record.clone());
                if let Err(e) = self.persist() {
                    self.entries.remove(&record.transition_id);
                    return Err(e);
                }
                Ok(record)
            }
        }
    }
    /// # Errors
    ///
    /// Returns an error when the record is missing, the applied binding
    /// conflicts with a previously recorded one, or validation/persist fails.
    /// The in-memory mutation is rolled back on any failure so the durable
    /// file stays authoritative.
    pub fn mark_applied(&mut self, id: &str, binding: SidecarHostBinding) -> Result<(), String> {
        let original = self
            .entries
            .get(id)
            .cloned()
            .ok_or("transition journal record not found")?;
        if original.phase == TransitionPhase::Applied {
            if original.new_binding.as_ref() == Some(&binding) {
                return Ok(());
            }
            return Err("transition journal applied binding conflict".into());
        }
        // Validate the would-be state before mutating memory: a validation
        // failure must not leave a non-durable mutation behind.
        let mut candidate = original.clone();
        candidate.phase = TransitionPhase::Applied;
        candidate.new_binding = Some(binding);
        validate(&candidate)?;
        // Commit to memory only after validation; roll back on persist
        // failure so the durable file stays authoritative.
        self.entries.insert(id.to_string(), candidate);
        if let Err(e) = self.persist() {
            self.entries.insert(id.to_string(), original);
            return Err(e);
        }
        Ok(())
    }
    /// # Errors
    ///
    /// Returns an error when the record is missing, is not terminal, already
    /// carries a successor binding, or validation/persist fails. The
    /// in-memory mutation is rolled back on any failure so the durable file
    /// stays authoritative.
    pub fn mark_terminal_applied(&mut self, id: &str) -> Result<(), String> {
        let original = self
            .entries
            .get(id)
            .cloned()
            .ok_or("transition journal record not found")?;
        if !original.target.terminal {
            return Err("non-terminal transition cannot record terminal receipt".into());
        }
        if original.phase == TransitionPhase::Applied {
            return if original.new_binding.is_none() {
                Ok(())
            } else {
                Err("terminal transition applied binding conflict".into())
            };
        }
        // Validate the would-be state before mutating memory: a validation
        // failure must not leave a non-durable mutation behind.
        let mut candidate = original.clone();
        candidate.phase = TransitionPhase::Applied;
        candidate.new_binding = None;
        validate(&candidate)?;
        // Commit to memory only after validation; roll back on persist
        // failure so the durable file stays authoritative.
        self.entries.insert(id.to_string(), candidate);
        if let Err(e) = self.persist() {
            self.entries.insert(id.to_string(), original);
            return Err(e);
        }
        Ok(())
    }
    /// # Errors
    ///
    /// Returns an error when persisting the removal fails. The in-memory
    /// entry is restored on failure so the durable file stays authoritative:
    /// recovery refreshes health from the in-memory journal, and a failed
    /// durable removal must not make the daemon report a stale row as gone
    /// until restart (P0-A/P1-F).
    pub fn clear(&mut self, id: &str) -> Result<(), String> {
        let Some(removed) = self.entries.remove(id) else {
            return Ok(());
        };
        if let Err(e) = self.persist() {
            self.entries.insert(id.to_string(), removed);
            return Err(e);
        }
        Ok(())
    }
    #[must_use]
    pub fn pending(&self) -> Vec<TransitionRecord> {
        self.entries.values().cloned().collect()
    }
    /// Test-only: insert a record without validation so fail-closed reconcile
    /// paths can be exercised against crash-interleaved/inconsistent state
    /// that a real `begin` would reject.
    #[cfg(feature = "test-support")]
    pub fn insert_unvalidated_for_test(&mut self, record: TransitionRecord) {
        self.entries.insert(record.transition_id.clone(), record);
    }
    fn persist(&self) -> Result<(), String> {
        let disk = Disk {
            version: VERSION,
            entries: self.entries.clone(),
        };
        let bytes =
            serde_json::to_vec(&disk).map_err(|e| format!("encode transition journal: {e}"))?;
        if bytes.len() > MAX_BYTES {
            return Err("transition journal byte cap reached".into());
        }
        atomic_write_owner_only(&self.dir.join(FILE), &bytes)
            .map_err(|e| format!("persist transition journal: {e}"))
    }
}

fn validate(record: &TransitionRecord) -> Result<(), String> {
    for value in [
        &record.transition_id,
        &record.session_id,
        &record.device_id,
        &record.workspace_id,
        &record.authenticated_principal,
        &record.target.principal,
    ] {
        valid(value)?;
    }
    if record.target.controller_epoch == 0
        || record.created_unix <= 0
        || record.expires_unix <= record.created_unix
        || record.target.binding_expires_unix <= record.created_unix
        || record.target.binding_expires_unix > record.expires_unix
    {
        return Err("invalid transition journal epoch or expiry".into());
    }
    // The record's `expires_unix` is the host-TTL bound: recovery treats an
    // expired record as provably moot only because the supervisor sweeps
    // hosts whose TTL passed. A record whose expiry is *earlier* than the
    // host it references could be cleared while that host is still alive, so
    // the bound must cover every binding the record can touch (P0-A).
    if record.expires_unix < record.old_binding.host_expires_unix
        || record
            .new_binding
            .as_ref()
            .is_some_and(|binding| record.expires_unix < binding.host_expires_unix)
    {
        return Err("invalid transition journal host-expiry bound".into());
    }
    for binding in std::iter::once(&record.old_binding).chain(record.new_binding.iter()) {
        for value in [
            &binding.device_id,
            &binding.workspace_id,
            &binding.owner_principal,
            &binding.host_nonce,
        ] {
            valid(value)?;
        }
        if binding.controller_epoch == 0
            || binding.binding_expires_unix <= 0
            // Same rule as the supervisor (`validate_runtime_lifetimes`): the
            // host may expire together with, never before, its binding.
            || binding.host_expires_unix < binding.binding_expires_unix
        {
            return Err("invalid transition journal binding".into());
        }
        if binding.child_pid.is_some() != binding.child_process_birth.is_some() {
            return Err("transition journal binding has incomplete child identity".into());
        }
    }
    if record.phase == TransitionPhase::Applied
        && record.new_binding.is_none()
        && !record.target.terminal
    {
        return Err("applied transition missing binding".into());
    }
    // Cross-field invariant (ADR 0011 / P0-A): `target.terminal` and `kind`
    // must agree. Recovery derives terminality from `kind`
    // (Close|Terminate) while the journal records it on the target; a
    // structurally valid non-terminal kind with `terminal=true` would be
    // replayed as non-terminal (expecting a successor binding) while
    // `mark_terminal_applied` would accept a terminal receipt with none, and
    // a terminal kind with `terminal=false` would be replayed as a
    // non-terminal mutation. Both shapes are rejected fail-closed.
    let kind_is_terminal = matches!(
        record.kind,
        TransitionKind::Close | TransitionKind::Terminate
    );
    if record.target.terminal != kind_is_terminal {
        return Err("transition kind/target.terminal mismatch".into());
    }
    Ok(())
}
fn valid(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 256
        || value
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        Err("invalid transition journal identifier".into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
