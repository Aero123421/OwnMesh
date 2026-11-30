//! Unified approval challenge (schema v2).
//!
//! One [`ApprovalChallenge`] shape covers single and batch human approvals.
//! Each item binds an exact action digest computed by the daemon from the
//! normalized operation, so a decision can never approve a different action.
//! Approving may require a user-verification proof ([`UvProof`]) checked by a
//! platform [`UvAttestor`] against [`ApprovalChallenge::binding_message`],
//! which binds the exact decision (including any grant and its lifetime), so a
//! proof for "approve once" can never mint a grant; minting a
//! [`crate::scoped_grant::ScopedGrant`] from a decision always requires one.

use crate::scoped_grant::{GrantTarget, MAX_SCOPED_GRANT_TTL_SECS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Wire schema version of [`ApprovalChallenge`].
pub const APPROVAL_CHALLENGE_SCHEMA_VERSION: u32 = 2;
/// A challenge must be answered within five minutes.
pub const MAX_APPROVAL_CHALLENGE_TTL_SECS: i64 = 5 * 60;
/// Upper bound on items in one batch challenge.
pub const MAX_APPROVAL_BATCH_ITEMS: usize = 16;

/// Single operation or a reviewed batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    Single,
    Batch,
}

/// User-verification method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UvMethod {
    /// WebAuthn passkey assertion.
    Passkey,
    /// Platform biometric/PIN (Touch ID, Windows Hello).
    PlatformAuthenticator,
    /// Local OS credential prompt.
    LocalOsPrompt,
}

/// One action under review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalItem {
    /// Lowercase hex SHA-256 of the normalized action (daemon-computed).
    pub action_digest: String,
    pub capability: String,
    /// Human-readable summary shown to the approver.
    pub summary: String,
}

/// Server-issued approval challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalChallenge {
    pub schema_version: u32,
    pub challenge_id: String,
    /// Single-use random nonce, at least 32 hex characters.
    pub nonce: String,
    pub mode: ApprovalMode,
    pub items: Vec<ApprovalItem>,
    pub principal_id: String,
    pub device_id: String,
    pub issued_at_unix: i64,
    pub expires_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_uv: Option<UvMethod>,
    /// Grant the approver may additionally mint (always requires UV).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_offer: Option<GrantTarget>,
}

/// The approver's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApprovalDecision {
    ApproveOnce,
    ApproveWithGrant { ttl_secs: i64 },
    Deny,
}

/// User-verification evidence bound to one challenge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UvProof {
    pub method: UvMethod,
    pub challenge_id: String,
    pub nonce: String,
    /// Opaque platform assertion over [`ApprovalChallenge::binding_message`]
    /// for the decision being submitted.
    pub assertion: String,
}

/// Platform verifier for [`UvProof`] assertions.
pub trait UvAttestor {
    /// Verify that `proof.assertion` is a valid user-verified signature over
    /// `challenge.binding_message(decision)` for `proof.method`.
    fn verify(
        &self,
        challenge: &ApprovalChallenge,
        decision: &ApprovalDecision,
        proof: &UvProof,
    ) -> Result<(), String>;
}

/// Result of resolving a challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Denied,
    /// Exactly these action digests may run once each.
    ApprovedOnce {
        action_digests: Vec<String>,
    },
    /// Approved once, plus a grant of the offered target for `ttl_secs`.
    ApprovedWithGrant {
        action_digests: Vec<String>,
        grant: GrantTarget,
        ttl_secs: i64,
    },
}

/// Identifiers are newline-joined into the binding message, so control
/// characters (`\n`, `\r`, `\0`, DEL, ...) could forge extra binding lines.
fn has_control_chars(value: &str) -> bool {
    value.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Grant lifetime a decision will actually mint (the binding signs this).
fn clamped_grant_ttl(ttl_secs: i64) -> i64 {
    ttl_secs.min(MAX_SCOPED_GRANT_TTL_SECS)
}

impl ApprovalDecision {
    /// Canonical decision intent covered by a UV assertion.
    fn binding_intent(&self) -> String {
        match self {
            Self::Deny => "deny".into(),
            Self::ApproveOnce => "approve_once".into(),
            Self::ApproveWithGrant { ttl_secs } => {
                format!("approve_with_grant:{}", clamped_grant_ttl(*ttl_secs))
            }
        }
    }
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() >= len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl ApprovalChallenge {
    /// Fail-closed structural checks.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != APPROVAL_CHALLENGE_SCHEMA_VERSION {
            return Err("approval challenge schema_version must be 2".into());
        }
        if self.challenge_id.trim().is_empty()
            || self.challenge_id.len() > 128
            || has_control_chars(&self.challenge_id)
        {
            return Err("approval challenge id is invalid".into());
        }
        if !is_lower_hex(&self.nonce, 32) || self.nonce.len() > 128 {
            return Err("approval nonce must be 32-128 lowercase hex characters".into());
        }
        if self.principal_id.trim().is_empty() || self.device_id.trim().is_empty() {
            return Err("approval challenge principal and device are required".into());
        }
        if has_control_chars(&self.principal_id) || has_control_chars(&self.device_id) {
            return Err(
                "approval challenge principal and device must not contain control characters"
                    .into(),
            );
        }
        let ttl = self.expires_unix.saturating_sub(self.issued_at_unix);
        if ttl <= 0 || ttl > MAX_APPROVAL_CHALLENGE_TTL_SECS {
            return Err("approval challenge lifetime must be within five minutes".into());
        }
        let count_ok = match self.mode {
            ApprovalMode::Single => self.items.len() == 1,
            ApprovalMode::Batch => (2..=MAX_APPROVAL_BATCH_ITEMS).contains(&self.items.len()),
        };
        if !count_ok {
            return Err("approval item count does not match the challenge mode".into());
        }
        let mut digests = BTreeSet::new();
        for item in &self.items {
            if item.action_digest.len() != 64 || !is_lower_hex(&item.action_digest, 64) {
                return Err("approval action digest must be lowercase hex SHA-256".into());
            }
            if !digests.insert(item.action_digest.as_str()) {
                return Err("approval batch repeats an action digest".into());
            }
            if item.capability.trim().is_empty() {
                return Err("approval item capability is required".into());
            }
        }
        Ok(())
    }

    /// Canonical bytes a UV assertion must cover: every binding field, in a
    /// fixed order, newline-separated, ending with the decision intent
    /// (`deny`, `approve_once`, or `approve_with_grant:<clamped ttl>`) and the
    /// offered grant as JSON (`null` when none). JSON escapes every control
    /// character, so offer fields cannot forge extra lines.
    #[must_use]
    pub fn binding_message(&self, decision: &ApprovalDecision) -> String {
        let mode = match self.mode {
            ApprovalMode::Single => "single",
            ApprovalMode::Batch => "batch",
        };
        let digests: Vec<&str> = self
            .items
            .iter()
            .map(|item| item.action_digest.as_str())
            .collect();
        // Serializing a derived enum of strings cannot fail; an empty
        // fallback still differs from every real encoding (`null`/`{...}`).
        let grant_offer = serde_json::to_string(&self.grant_offer).unwrap_or_default();
        format!(
            "ownmesh.approval/2\n{}\n{}\n{mode}\n{}\n{}\n{}\n{}\n{}\n{grant_offer}",
            self.challenge_id,
            self.nonce,
            self.principal_id,
            self.device_id,
            self.expires_unix,
            digests.join(","),
            decision.binding_intent(),
        )
    }

    /// Resolve `decision` at `now_unix`, verifying any required UV proof.
    pub fn resolve(
        &self,
        decision: &ApprovalDecision,
        proof: Option<&UvProof>,
        attestor: &dyn UvAttestor,
        now_unix: i64,
    ) -> Result<ApprovalOutcome, String> {
        self.validate()?;
        if now_unix < self.issued_at_unix || now_unix >= self.expires_unix {
            return Err("approval challenge is not live".into());
        }
        if *decision == ApprovalDecision::Deny {
            return Ok(ApprovalOutcome::Denied);
        }
        if let ApprovalDecision::ApproveWithGrant { ttl_secs } = decision {
            if *ttl_secs <= 0 {
                return Err("grant ttl must be positive".into());
            }
            if self.grant_offer.is_none() {
                return Err("challenge did not offer a grant".into());
            }
        }
        let wants_grant = matches!(decision, ApprovalDecision::ApproveWithGrant { .. });
        let required = match (self.required_uv, wants_grant) {
            (Some(method), _) => Some(method),
            (None, true) => return Err("minting a grant requires user verification".into()),
            (None, false) => None,
        };
        if let Some(method) = required {
            let proof = proof.ok_or("approval requires a user-verification proof")?;
            if proof.method != method
                || proof.challenge_id != self.challenge_id
                || proof.nonce != self.nonce
            {
                return Err("user-verification proof is bound to a different challenge".into());
            }
            attestor.verify(self, decision, proof)?;
        }
        let action_digests = self
            .items
            .iter()
            .map(|item| item.action_digest.clone())
            .collect();
        match decision {
            ApprovalDecision::ApproveWithGrant { ttl_secs } => {
                let grant = self
                    .grant_offer
                    .clone()
                    .ok_or("challenge did not offer a grant")?;
                Ok(ApprovalOutcome::ApprovedWithGrant {
                    action_digests,
                    grant,
                    ttl_secs: clamped_grant_ttl(*ttl_secs),
                })
            }
            _ => Ok(ApprovalOutcome::ApprovedOnce { action_digests }),
        }
    }
}
