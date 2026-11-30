//! Built-in access presets and the Developer sandboxed-command lift.

use crate::dev_commands::{TAG_SAFE_DEV_COMMAND, TAG_SANDBOX_ENFORCED};
use crate::{
    AccessPreset, Decision, OperationFacts, PolicyDocument, PolicyRule, PolicyVerdict,
    CAPABILITY_COMMAND_RUN_UNSANDBOXED, TAG_READS_SENSITIVE_LOCATION, TAG_WRITES_EXECUTION_TRAP,
    TAG_WRITES_SENSITIVE_LOCATION,
};

/// Developer rule that asks before any `command.run`.
pub const DEV_ASK_COMMAND_RULE_ID: &str = "dev-ask-command";

/// Provenance id reported when the Developer preset auto-allows a vetted
/// command because it will run inside an enforced OS sandbox.
pub const DEV_SANDBOXED_ALLOW_RULE_ID: &str = "dev-allow-sandboxed-safe-command";

fn simple_rule(
    id: &str,
    decision: Decision,
    priority: i32,
    capability: &str,
    description: &str,
) -> PolicyRule {
    PolicyRule {
        id: id.to_owned(),
        decision,
        priority,
        capability: capability.to_owned(),
        when_elevated: None,
        when_kind: None,
        path_prefix: None,
        program_equals: None,
        when_tag: None,
        description: Some(description.to_owned()),
    }
}

/// Lift the Developer preset's generic command `Ask` to `Allow`.
///
/// Applies only when every condition holds: the preset is Developer; the
/// operation is a non-elevated structured `command.run`; the daemon tagged it
/// both `safe_dev_command` (vetted argv) and `sandbox_enforced` (the launch
/// carries a host-enforceable sandbox profile); and the generic
/// [`DEV_ASK_COMMAND_RULE_ID`] rule is the *only* non-Allow match. Any Deny or
/// any other Ask (elevation, unsandboxed, user-added rules) blocks the lift.
pub(crate) fn developer_sandboxed_lift(
    doc: &PolicyDocument,
    matched: &[&PolicyRule],
    facts: &OperationFacts,
) -> Option<PolicyVerdict> {
    let tagged = |tag: &str| facts.tags.iter().any(|candidate| candidate == tag);
    if doc.preset != AccessPreset::Developer
        || facts.capability != "command.run"
        || facts.kind != "structured"
        || facts.elevated
        || !tagged(TAG_SAFE_DEV_COMMAND)
        || !tagged(TAG_SANDBOX_ENFORCED)
    {
        return None;
    }
    let mut blockers = matched
        .iter()
        .filter(|rule| rule.decision != Decision::Allow);
    match (blockers.next(), blockers.next()) {
        (Some(rule), None)
            if rule.id == DEV_ASK_COMMAND_RULE_ID && rule.decision == Decision::Ask =>
        {
            Some(PolicyVerdict {
                decision: Decision::Allow,
                matched_rule_id: Some(DEV_SANDBOXED_ALLOW_RULE_ID.to_owned()),
                reason: "vetted developer command runs inside an enforced OS sandbox".into(),
            })
        }
        _ => None,
    }
}

/// Ask before a restricted preset reads a credential-like file.
///
/// Specification §7.1 promises that Recommended confirms access to credentials.
/// Reads are otherwise allowed outright there, so without this rule a workspace
/// `.env` or private key would reach a connected model with no human in the
/// loop. The daemon supplies the tag from the resolved path; the rule never
/// fires on a client- or model-supplied claim.
///
/// This is an `Ask`, never a `Deny`: the user can still approve the read, and
/// the full-access presets do not carry this rule at all.
pub(crate) fn sensitive_read_ask_rule(id: &str) -> PolicyRule {
    PolicyRule {
        id: id.to_owned(),
        decision: Decision::Ask,
        priority: 60,
        capability: "filesystem.read".into(),
        when_elevated: None,
        when_kind: None,
        path_prefix: None,
        program_equals: None,
        when_tag: Some(TAG_READS_SENSITIVE_LOCATION.into()),
        description: Some("confirm reads of credential-like paths".into()),
    }
}

/// Ask before a restricted preset writes to a credential-like path.
fn sensitive_write_ask_rule(id: &str) -> PolicyRule {
    PolicyRule {
        id: id.to_owned(),
        decision: Decision::Ask,
        priority: 65,
        capability: "filesystem.write".into(),
        when_elevated: None,
        when_kind: None,
        path_prefix: None,
        program_equals: None,
        when_tag: Some(TAG_WRITES_SENSITIVE_LOCATION.into()),
        description: Some("confirm writes to credential-like paths".into()),
    }
}

/// Ask before a restricted preset writes to an execution-trap path.
fn execution_trap_write_ask_rule(id: &str) -> PolicyRule {
    PolicyRule {
        id: id.to_owned(),
        decision: Decision::Ask,
        priority: 70,
        capability: "filesystem.write".into(),
        when_elevated: None,
        when_kind: None,
        path_prefix: None,
        program_equals: None,
        when_tag: Some(TAG_WRITES_EXECUTION_TRAP.into()),
        description: Some("confirm writes to execution-trap paths".into()),
    }
}

/// Built-in presets.
#[must_use]
// Keeping each complete preset together makes its security rules auditable.
pub fn preset_document(preset: AccessPreset) -> PolicyDocument {
    match preset {
        AccessPreset::WorkspaceOnly => PolicyDocument {
            preset,
            note: Some(
                "Workspace-relative FS only; command.run denied until OS process confinement exists"
                    .into(),
            ),
            rules: vec![
                PolicyRule {
                    id: "ws-deny-elevated".into(),
                    decision: Decision::Deny,
                    priority: 100,
                    capability: "*".into(),
                    when_elevated: Some(true),
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("elevated ops denied in Workspace Only".into()),
                },
                // Arbitrary structured/raw commands can open absolute paths and escape
                // registered workspace roots. Fail closed until OS-level confinement exists.
                PolicyRule {
                    id: "ws-deny-command-until-confinement".into(),
                    decision: Decision::Deny,
                    priority: 95,
                    capability: "command.run".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some(
                        "command.run denied in workspace_only until OS process confinement"
                            .into(),
                    ),
                },
                // Interactive PTY/shell sessions are command execution: stdin can run
                // arbitrary commands outside workspace custody. Deny until confinement.
                PolicyRule {
                    id: "ws-deny-session-open-until-confinement".into(),
                    decision: Decision::Deny,
                    priority: 95,
                    capability: "session.open".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some(
                        "session.open denied in workspace_only until OS process confinement"
                            .into(),
                    ),
                },
                PolicyRule {
                    id: "ws-deny-command-unsandboxed".into(),
                    decision: Decision::Deny,
                    priority: 95,
                    capability: CAPABILITY_COMMAND_RUN_UNSANDBOXED.into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some(
                        "unsandboxed command execution denied in Workspace Only".into(),
                    ),
                },
                execution_trap_write_ask_rule("ws-ask-execution-trap-write"),
                sensitive_write_ask_rule("ws-ask-sensitive-write"),
                PolicyRule {
                    id: "ws-ask-write".into(),
                    decision: Decision::Ask,
                    priority: 50,
                    capability: "filesystem.write".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("confirm writes".into()),
                },
                PolicyRule {
                    id: "ws-allow-read".into(),
                    decision: Decision::Allow,
                    priority: 10,
                    capability: "filesystem.read".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("allow workspace reads".into()),
                },
                PolicyRule {
                    id: "ws-allow-system-diagnose".into(),
                    decision: Decision::Allow,
                    priority: 10,
                    capability: "system.diagnose".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("allow read-only system diagnostics".into()),
                },
                PolicyRule {
                    id: "ws-allow-logs-read".into(),
                    decision: Decision::Allow,
                    priority: 10,
                    capability: "logs.read".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("allow read-only log queries".into()),
                },
                sensitive_read_ask_rule("ws-ask-sensitive-read"),
            ],
        },
        AccessPreset::Recommended => PolicyDocument {
            preset,
            note: Some(
                "Balanced defaults: ask on write, allow reads; command.run denied until OS confinement"
                    .into(),
            ),
            rules: vec![
                PolicyRule {
                    id: "rec-ask-elevated".into(),
                    decision: Decision::Ask,
                    priority: 100,
                    capability: "*".into(),
                    when_elevated: Some(true),
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("confirm elevated".into()),
                },
                // Same confinement gap as workspace_only: cwd binding alone cannot stop
                // interpreter/absolute-path escapes. Fail closed until a real sandbox exists.
                PolicyRule {
                    id: "rec-deny-command-until-confinement".into(),
                    decision: Decision::Deny,
                    priority: 95,
                    capability: "command.run".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some(
                        "command.run denied in recommended until OS process confinement".into(),
                    ),
                },
                PolicyRule {
                    id: "rec-deny-session-open-until-confinement".into(),
                    decision: Decision::Deny,
                    priority: 95,
                    capability: "session.open".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some(
                        "session.open denied in recommended until OS process confinement".into(),
                    ),
                },
                PolicyRule {
                    id: "rec-ask-command-unsandboxed".into(),
                    decision: Decision::Ask,
                    priority: 95,
                    capability: CAPABILITY_COMMAND_RUN_UNSANDBOXED.into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("confirm unsandboxed command execution".into()),
                },
                execution_trap_write_ask_rule("rec-ask-execution-trap-write"),
                sensitive_write_ask_rule("rec-ask-sensitive-write"),
                PolicyRule {
                    id: "rec-ask-write".into(),
                    decision: Decision::Ask,
                    priority: 50,
                    capability: "filesystem.write".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("confirm writes".into()),
                },
                PolicyRule {
                    id: "rec-allow-read".into(),
                    decision: Decision::Allow,
                    priority: 10,
                    capability: "filesystem.read".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("allow reads".into()),
                },
                PolicyRule {
                    id: "rec-allow-system-diagnose".into(),
                    decision: Decision::Allow,
                    priority: 10,
                    capability: "system.diagnose".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("allow read-only system diagnostics".into()),
                },
                PolicyRule {
                    id: "rec-allow-logs-read".into(),
                    decision: Decision::Allow,
                    priority: 10,
                    capability: "logs.read".into(),
                    when_elevated: None,
                    when_kind: None,
                    path_prefix: None,
                    program_equals: None,
                    when_tag: None,
                    description: Some("allow read-only log queries".into()),
                },
                sensitive_read_ask_rule("rec-ask-sensitive-read"),
            ],
        },
        AccessPreset::FullUserAccess => PolicyDocument {
            preset,
            note: Some("User-level full access; elevated still asks".into()),
            rules: vec![PolicyRule {
                id: "fua-ask-elevated".into(),
                decision: Decision::Ask,
                priority: 100,
                capability: "*".into(),
                when_elevated: Some(true),
                when_kind: None,
                path_prefix: None,
                program_equals: None,
                when_tag: None,
                description: Some("confirm elevated only".into()),
            }],
        },
        AccessPreset::FullAccess => PolicyDocument {
            preset,
            note: Some("Full Access: all allow, no hidden denies".into()),
            // Intentionally empty — default allow. No hidden hard deny.
            rules: vec![],
        },
        AccessPreset::Developer => PolicyDocument {
            preset,
            note: Some(
                "Developer: vetted read-only inspection commands auto-run only inside an \
enforced read-only OS sandbox; every other command asks"
                    .into(),
            ),
            rules: vec![
                PolicyRule {
                    when_elevated: Some(true),
                    ..simple_rule("dev-ask-elevated", Decision::Ask, 100, "*", "confirm elevated")
                },
                // Interactive sessions are never launched inside the per-command sandbox.
                simple_rule(
                    "dev-deny-session-open-until-confinement",
                    Decision::Deny,
                    95,
                    "session.open",
                    "session.open denied in developer until session confinement",
                ),
                simple_rule(
                    "dev-ask-command-unsandboxed",
                    Decision::Ask,
                    95,
                    CAPABILITY_COMMAND_RUN_UNSANDBOXED,
                    "confirm unsandboxed command execution",
                ),
                execution_trap_write_ask_rule("dev-ask-execution-trap-write"),
                sensitive_write_ask_rule("dev-ask-sensitive-write"),
                simple_rule(
                    "dev-ask-write",
                    Decision::Ask,
                    50,
                    "filesystem.write",
                    "confirm writes",
                ),
                simple_rule(
                    DEV_ASK_COMMAND_RULE_ID,
                    Decision::Ask,
                    40,
                    "command.run",
                    "confirm commands that are not vetted for sandboxed auto-run",
                ),
                simple_rule(
                    "dev-allow-read",
                    Decision::Allow,
                    10,
                    "filesystem.read",
                    "allow reads",
                ),
                simple_rule(
                    "dev-allow-system-diagnose",
                    Decision::Allow,
                    10,
                    "system.diagnose",
                    "allow read-only system diagnostics",
                ),
                simple_rule(
                    "dev-allow-logs-read",
                    Decision::Allow,
                    10,
                    "logs.read",
                    "allow read-only log queries",
                ),
                sensitive_read_ask_rule("dev-ask-sensitive-read"),
            ],
        },
        AccessPreset::Custom => PolicyDocument {
            preset,
            note: Some("Empty custom policy; fails closed (default deny) until rules added".into()),
            rules: vec![],
        },
    }
}
