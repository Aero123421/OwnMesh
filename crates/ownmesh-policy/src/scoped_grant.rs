//! Unified scoped grants (schema v2).
//!
//! [`ScopedGrant`] replaces the two legacy overlays with one typed shape:
//! [`GrantTarget::PathScope`] subsumes path-scoped [`TemporaryGrant`] rows and
//! [`GrantTarget::ToolAllowlist`] subsumes [`BoundedToolGrant`] rows.
//!
//! Non-escalation invariants (enforced at match time, independent of how the
//! row was minted or migrated):
//! - a grant only ever lifts `Ask` to `Allow`; an explicit `Deny` always wins;
//! - never for elevated operations, credential-like (sensitive) locations,
//!   execution-trap writes, or `command.run_unsandboxed`;
//! - lifetime is clamped to [`MAX_SCOPED_GRANT_TTL_SECS`] (4 hours);
//! - path scopes never cover `command.*`, bind one concrete (non-wildcard)
//!   filesystem capability, and are bound to one workspace.

use crate::{
    canonical_bounded_tool, capability_match, evaluate, facts_bounded_tool,
    operation_forbids_grant_lift, path_components, path_scope_contains,
    temporary_grant_requires_operation_binding, temporary_grant_requires_path_scope,
    BoundedToolGrant, Decision, OperationFacts, PolicyDocument, PolicyVerdict, TemporaryGrant,
    MAX_BOUNDED_TOOL_GRANT_TOOLS, MAX_BOUNDED_TOOL_GRANT_USES, TAG_READS_SENSITIVE_LOCATION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Component, Path};

/// Wire schema version of [`ScopedGrant`].
pub const SCOPED_GRANT_SCHEMA_VERSION: u32 = 2;

/// Hard lifetime ceiling for any scoped grant (4 hours).
pub const MAX_SCOPED_GRANT_TTL_SECS: i64 = 4 * 60 * 60;

/// What a scoped grant covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantTarget {
    /// One filesystem capability on a workspace-relative path and descendants.
    PathScope {
        capability: String,
        workspace_id: String,
        path_prefix: String,
    },
    /// Up to eight canonical MCP/CLI tools, optionally pinned to a workspace.
    ToolAllowlist {
        tools: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workspace_id: Option<String>,
    },
}

/// Time-, principal-, and device-bound overlay that may lift `Ask` only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedGrant {
    pub schema_version: u32,
    pub id: String,
    pub principal_id: String,
    pub device_id: String,
    pub target: GrantTarget,
    pub issued_at_unix: i64,
    pub expires_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    #[serde(default)]
    pub uses: u32,
}

/// True when no grant of any kind may lift `facts` (superset of
/// [`operation_forbids_grant_lift`]: also elevated and sensitive reads).
#[must_use]
pub fn scoped_grant_forbidden(facts: &OperationFacts) -> bool {
    operation_forbids_grant_lift(facts)
        || facts.elevated
        || facts
            .tags
            .iter()
            .any(|tag| tag == TAG_READS_SENSITIVE_LOCATION)
}

fn bounded_text(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max
}

fn canonical_workspace(workspace: &str) -> bool {
    workspace.len() <= 128
        && workspace.starts_with("ws_")
        && workspace
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

impl ScopedGrant {
    /// Mint a grant, clamping the requested lifetime to the 4 hour ceiling.
    pub fn issue(
        id: String,
        principal_id: String,
        device_id: String,
        target: GrantTarget,
        now_unix: i64,
        requested_ttl_secs: i64,
    ) -> Result<Self, String> {
        if requested_ttl_secs <= 0 {
            return Err("scoped grant ttl must be positive".into());
        }
        let grant = Self {
            schema_version: SCOPED_GRANT_SCHEMA_VERSION,
            id,
            principal_id,
            device_id,
            target,
            issued_at_unix: now_unix,
            expires_unix: now_unix
                .saturating_add(requested_ttl_secs.min(MAX_SCOPED_GRANT_TTL_SECS)),
            max_uses: None,
            uses: 0,
        };
        grant.validate()?;
        Ok(grant)
    }

    /// Fail-closed field checks used at mint, load, and match.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SCOPED_GRANT_SCHEMA_VERSION {
            return Err(format!(
                "scoped grant schema_version must be {SCOPED_GRANT_SCHEMA_VERSION}"
            ));
        }
        if !bounded_text(&self.id, 128)
            || !bounded_text(&self.principal_id, 512)
            || !bounded_text(&self.device_id, 256)
        {
            return Err("scoped grant id, principal, or device is invalid".into());
        }
        let ttl = self.expires_unix.saturating_sub(self.issued_at_unix);
        if self.issued_at_unix <= 0 || ttl <= 0 || ttl > MAX_SCOPED_GRANT_TTL_SECS {
            return Err("scoped grant lifetime must be within 4 hours".into());
        }
        if let Some(max_uses) = self.max_uses {
            if max_uses == 0 || max_uses > MAX_BOUNDED_TOOL_GRANT_USES || self.uses > max_uses {
                return Err("scoped grant max_uses is invalid".into());
            }
        }
        match &self.target {
            GrantTarget::PathScope {
                capability,
                workspace_id,
                path_prefix,
            } => {
                if !temporary_grant_requires_path_scope(capability)
                    || temporary_grant_requires_operation_binding(capability)
                {
                    return Err("path scope grants cover filesystem capabilities only".into());
                }
                if capability.contains('*') {
                    return Err("path scope grants bind one concrete capability".into());
                }
                if !canonical_workspace(workspace_id) {
                    return Err("path scope workspace must be a canonical ws_... id".into());
                }
                if path_components(path_prefix).is_none()
                    || matches!(
                        Path::new(path_prefix).components().next(),
                        Some(Component::RootDir | Component::Prefix(_))
                    )
                {
                    return Err("path scope must be workspace-relative without `..`".into());
                }
            }
            GrantTarget::ToolAllowlist {
                tools,
                workspace_id,
            } => {
                if tools.is_empty() || tools.len() > MAX_BOUNDED_TOOL_GRANT_TOOLS {
                    return Err("tool allowlist must list 1-8 canonical tools".into());
                }
                let mut seen = BTreeSet::new();
                for tool in tools {
                    let canonical = canonical_bounded_tool(tool)
                        .ok_or_else(|| format!("unknown or wildcard tool {tool}"))?;
                    if !seen.insert(canonical) {
                        return Err(format!("duplicate tool {canonical}"));
                    }
                }
                if workspace_id
                    .as_deref()
                    .is_some_and(|workspace| !canonical_workspace(workspace))
                {
                    return Err("tool allowlist workspace must be a canonical ws_... id".into());
                }
            }
        }
        Ok(())
    }

    /// True when this grant may lift an `Ask` for `facts`.
    #[must_use]
    pub fn matches(
        &self,
        facts: &OperationFacts,
        principal_id: &str,
        device_id: Option<&str>,
        now_unix: i64,
    ) -> bool {
        if scoped_grant_forbidden(facts)
            || self.validate().is_err()
            || self.principal_id != principal_id
            || self.expires_unix <= now_unix
            || self.max_uses.is_some_and(|max| self.uses >= max)
            || device_id.map(str::trim) != Some(self.device_id.as_str())
        {
            return false;
        }
        let facts_workspace = facts.workspace_id.as_deref();
        match &self.target {
            GrantTarget::PathScope {
                capability,
                workspace_id,
                path_prefix,
            } => {
                capability_match(capability, &facts.capability)
                    && facts_workspace == Some(workspace_id.as_str())
                    && facts
                        .path
                        .as_deref()
                        .is_some_and(|path| path_scope_contains(path_prefix, path))
            }
            GrantTarget::ToolAllowlist {
                tools,
                workspace_id,
            } => {
                workspace_id
                    .as_deref()
                    .is_none_or(|workspace| facts_workspace == Some(workspace))
                    && facts_bounded_tool(facts).is_some_and(|tool| {
                        tools
                            .iter()
                            .any(|listed| canonical_bounded_tool(listed) == Some(tool))
                    })
            }
        }
    }

    /// Migrate a legacy path-scoped [`TemporaryGrant`]. Command, unscoped,
    /// workspace-less, identity-bound, elevated, and expired rows are refused.
    pub fn from_temporary(
        grant: &TemporaryGrant,
        device_id: &str,
        now_unix: i64,
    ) -> Result<Self, String> {
        if temporary_grant_requires_operation_binding(&grant.capability) {
            return Err("command temporary grants are never migrated".into());
        }
        if grant.kind.is_some()
            || grant.program_equals.is_some()
            || grant.elevated.is_some()
            || grant.executable_identity.is_some()
        {
            return Err("identity-bound legacy grant rows are not migrated".into());
        }
        let (Some(path_prefix), Some(workspace_id)) = (&grant.path_prefix, &grant.workspace_id)
        else {
            return Err("only path- and workspace-scoped temporary grants migrate".into());
        };
        if grant.expires_unix <= now_unix {
            return Err("expired temporary grant is not migrated".into());
        }
        let migrated = Self {
            schema_version: SCOPED_GRANT_SCHEMA_VERSION,
            id: grant.id.clone(),
            principal_id: grant.principal_id.clone(),
            device_id: device_id.to_owned(),
            target: GrantTarget::PathScope {
                capability: grant.capability.trim().to_owned(),
                workspace_id: workspace_id.clone(),
                path_prefix: path_prefix.clone(),
            },
            issued_at_unix: now_unix,
            expires_unix: grant
                .expires_unix
                .min(now_unix.saturating_add(MAX_SCOPED_GRANT_TTL_SECS)),
            max_uses: None,
            uses: 0,
        };
        migrated.validate()?;
        Ok(migrated)
    }

    /// Migrate a [`BoundedToolGrant`], preserving device, workspace, and uses.
    pub fn from_bounded_tool(grant: &BoundedToolGrant, now_unix: i64) -> Result<Self, String> {
        grant.validate()?;
        if grant.expires_unix <= now_unix {
            return Err("expired bounded tool grant is not migrated".into());
        }
        let tools = grant
            .tools
            .iter()
            .filter_map(|tool| canonical_bounded_tool(tool).map(str::to_owned))
            .collect();
        let migrated = Self {
            schema_version: SCOPED_GRANT_SCHEMA_VERSION,
            id: grant.id.clone(),
            principal_id: grant.principal_id.clone(),
            device_id: grant.device_id.trim().to_owned(),
            target: GrantTarget::ToolAllowlist {
                tools,
                workspace_id: grant.workspace_id.clone(),
            },
            issued_at_unix: grant.minted_at_unix,
            expires_unix: grant.expires_unix.min(
                grant
                    .minted_at_unix
                    .saturating_add(MAX_SCOPED_GRANT_TTL_SECS),
            ),
            max_uses: grant.max_uses,
            uses: grant.uses,
        };
        migrated.validate()?;
        Ok(migrated)
    }
}

/// Evaluate `facts`, letting a matching scoped grant lift `Ask` (never `Deny`).
#[must_use]
pub fn evaluate_with_scoped_grants(
    doc: &PolicyDocument,
    facts: &OperationFacts,
    grants: &[ScopedGrant],
    now_unix: i64,
    principal_id: &str,
    device_id: Option<&str>,
) -> PolicyVerdict {
    let verdict = evaluate(doc, facts);
    if verdict.decision != Decision::Ask {
        return verdict;
    }
    grants
        .iter()
        .find(|grant| grant.matches(facts, principal_id, device_id, now_unix))
        .map_or(verdict, |grant| PolicyVerdict {
            decision: Decision::Allow,
            matched_rule_id: Some(grant.id.clone()),
            reason: format!("scoped grant {}", grant.id),
        })
}
