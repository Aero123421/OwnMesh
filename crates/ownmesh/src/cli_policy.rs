//! `ownmesh policy` / `ownmesh grants` command tree and their strict value enums.
//!
//! Preset and decision values are closed `ValueEnum`s: an unknown value is a
//! usage error at parse time, never a silent fallback to `recommended`.

use crate::cli_v2::grant_mint_ttl;
use clap::{Subcommand, ValueEnum};
use ownmesh_policy::AccessPreset;

/// Built-in policy preset selectable from the CLI.
///
/// Underscore spellings (`workspace_only`) match `policy.toml` wire names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyPresetArg {
    /// Filesystem tools bound to registered workspaces; commands denied.
    #[value(alias = "workspace_only")]
    WorkspaceOnly,
    /// Workspace-bound tools; risky operations ask.
    Recommended,
    /// Recommended plus sandboxed auto-run of vetted developer commands.
    Developer,
    /// The user's whole account; sensitive operations still ask.
    #[value(alias = "full_user_access")]
    FullUserAccess,
    /// Everything the OS user can do, without hidden restrictive rules.
    #[value(alias = "full_access")]
    FullAccess,
}

impl PolicyPresetArg {
    /// The policy engine preset.
    #[must_use]
    pub const fn preset(self) -> AccessPreset {
        match self {
            Self::WorkspaceOnly => AccessPreset::WorkspaceOnly,
            Self::Recommended => AccessPreset::Recommended,
            Self::Developer => AccessPreset::Developer,
            Self::FullUserAccess => AccessPreset::FullUserAccess,
            Self::FullAccess => AccessPreset::FullAccess,
        }
    }

    /// Stable `policy.toml` / IPC wire name.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        self.preset().wire_name()
    }
}

/// Decision of a user-authored policy rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyDecisionArg {
    /// Allow matching operations.
    Allow,
    /// Ask for approval.
    Ask,
    /// Deny matching operations.
    Deny,
}

impl PolicyDecisionArg {
    /// Wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}

/// `ownmesh policy` subcommands.
#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// Show effective policy.
    Show,
    /// Select a built-in preset.
    Preset {
        /// Built-in preset.
        name: PolicyPresetArg,
        /// Whether an exact-bound remote MCP invocation may satisfy ordinary policy Ask.
        #[arg(long)]
        delegate_remote_mcp: Option<bool>,
        /// Optional exact-once key for scripted retries (generated when omitted).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Add or remove one bounded structured rule.
    #[command(subcommand)]
    Rule(PolicyRuleCmd),
    /// Validate policy files.
    Validate,
    /// Explain a decision.
    Explain {
        /// Operation description.
        query: String,
        /// Workspace-relative path targeted by the operation.
        #[arg(long)]
        path: Option<String>,
        /// Workspace in which the path is resolved (default workspace when omitted).
        #[arg(long)]
        workspace_id: Option<String>,
    },
}

/// `ownmesh grants` subcommands.
#[derive(Debug, Subcommand)]
pub enum GrantsCmd {
    /// List device-local grants.
    List,
    /// Show one grant.
    Show {
        /// Grant id.
        id: String,
    },
    /// Revoke one grant immediately.
    Revoke {
        /// Grant id.
        id: String,
    },
    /// Mint a passkey-approved bounded tool grant (Ask-only lift, TTL ≤ 4h).
    Mint {
        /// Canonical tool name (repeatable). No wildcards.
        #[arg(long = "tool", required = true)]
        tools: Vec<String>,
        /// Lifetime: `30m`, `4h`, or bare seconds (1s..=4h).
        #[arg(long = "ttl", visible_alias = "ttl-seconds", value_name = "DUR", value_parser = grant_mint_ttl)]
        ttl_seconds: i64,
        /// Optional max uses.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=10_000))]
        max_uses: Option<u32>,
        /// Optional workspace id.
        #[arg(long)]
        workspace_id: Option<String>,
        /// Optional exact-once key for scripted retries (generated when omitted).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

/// Structured `ownmesh policy rule` mutations.
#[derive(Debug, Subcommand)]
pub enum PolicyRuleCmd {
    /// Add one user-authored policy rule.
    Add {
        /// Stable rule id (`rule_...`).
        id: String,
        /// Rule decision.
        #[arg(long, value_enum)]
        decision: PolicyDecisionArg,
        /// Exact capability, `*`, or a trailing wildcard such as `filesystem.*`.
        #[arg(long)]
        capability: String,
        /// Priority within the same decision class.
        #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(i32).range(-1_000..=1_000))]
        priority: i32,
        /// Match elevated/non-elevated operations only.
        #[arg(long)]
        when_elevated: Option<bool>,
        /// Match an exact operation kind.
        #[arg(long)]
        when_kind: Option<String>,
        /// Match an exact path prefix.
        #[arg(long)]
        path_prefix: Option<String>,
        /// Match an exact program value.
        #[arg(long)]
        program_equals: Option<String>,
        /// Short human-readable rule description.
        #[arg(long)]
        description: Option<String>,
        /// Optional exact-once key for scripted retries (generated when omitted).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Remove one user-authored policy rule.
    Remove {
        /// Stable rule id (`rule_...`).
        id: String,
        /// Optional exact-once key for scripted retries (generated when omitted).
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}
