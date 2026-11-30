//! `ownmesh sandbox doctor`: live OS sandbox probe and workspace eligibility.
//!
//! The probe is the same [`probe_host_sandbox`] the daemon uses at command
//! admission, run in this process. Workspace eligibility comes from the
//! daemon (`workspace.show` → `sandbox_root_eligible`), which applies its own
//! protected-tree rule; the CLI adds only a read canary on the root.

use crate::cli::{Cli, SandboxCmd, SandboxDoctorArgs};
use crate::commands::ipc_util::{call_daemon_recoverable, ipc_exit_code};
use crate::output::{finish, Card, CliError, CommandOutput, Style};
use ownmesh_diagnostics::{DoctorCheck, DoctorReport};
use ownmesh_domain::ExitCode;
use ownmesh_exec::sandbox::{probe_host_sandbox, EnforcementTier, SandboxCapabilities};
use serde_json::{json, Value};

pub fn dispatch_sandbox(cli: &Cli, cmd: &SandboxCmd) -> Result<(), ExitCode> {
    match cmd {
        SandboxCmd::Doctor(args) => finish(cli, run_doctor(cli, args)),
    }
}

/// Short human badge for a probe, shared with `doctor` and `up`.
#[must_use]
pub fn sandbox_badge(caps: &SandboxCapabilities) -> String {
    let tier = tier_name(caps.tier);
    match caps.landlock_abi {
        Some(abi) => format!("{tier} ({}, landlock ABI {abi})", caps.mechanism),
        None => format!("{tier} ({})", caps.mechanism),
    }
}

/// Append the live sandbox probe to a `doctor` report.
///
/// Enforceable tiers pass; anything weaker warns (commands then fall back to
/// `Ask`, which is safe but noisier), so `doctor` never fails on this alone.
#[must_use]
pub fn with_sandbox_check(report: DoctorReport) -> DoctorReport {
    let caps = probe_host_sandbox();
    let message = format!("OS sandbox: {}", sandbox_badge(&caps));
    let mut check = if caps.can_enforce() {
        DoctorCheck::pass("sandbox", message)
    } else {
        DoctorCheck::warn("sandbox", message)
    };
    if !caps.gaps.is_empty() {
        check.detail = Some(caps.gaps.join("; "));
    }
    let mut checks = report.checks;
    checks.push(check);
    DoctorReport::from_checks(report.version, checks)
}

fn tier_name(tier: EnforcementTier) -> &'static str {
    match tier {
        EnforcementTier::Full => "full",
        EnforcementTier::Partial => "partial",
        EnforcementTier::BaselineOnly => "baseline_only",
        EnforcementTier::Unavailable => "unavailable",
    }
}

/// Outcome of `--test-workspace`.
#[derive(Debug, PartialEq, Eq)]
enum WorkspaceCheck {
    /// The daemon could not be asked; nothing was verified.
    NotTested { id: String, reason: String },
    Checked {
        id: String,
        root: String,
        eligible: bool,
        readable: bool,
    },
}

impl WorkspaceCheck {
    const fn passed(&self) -> bool {
        matches!(
            self,
            Self::Checked {
                eligible: true,
                readable: true,
                ..
            }
        )
    }

    fn to_json(&self) -> Value {
        match self {
            Self::NotTested { id, reason } => {
                json!({ "id": id, "tested": false, "reason": reason })
            }
            Self::Checked {
                id,
                root,
                eligible,
                readable,
            } => json!({
                "id": id,
                "tested": true,
                "root": root,
                "sandbox_root_eligible": eligible,
                "read_canary": readable,
            }),
        }
    }
}

fn check_workspace(cli: &Cli, id: &str) -> Result<WorkspaceCheck, CliError> {
    match call_daemon_recoverable(cli, "ops.workspace.show", Some(json!({ "id": id }))) {
        Ok(value) => {
            let root = value["root"].as_str().unwrap_or_default().to_owned();
            let readable = !root.is_empty() && std::fs::read_dir(&root).is_ok();
            Ok(WorkspaceCheck::Checked {
                id: id.to_owned(),
                root,
                eligible: value["sandbox_root_eligible"].as_bool() == Some(true),
                readable,
            })
        }
        Err(err) if ipc_exit_code(&err) == ExitCode::DeviceOffline => {
            Ok(WorkspaceCheck::NotTested {
                id: id.to_owned(),
                reason: "ownmeshd is not running; workspace roots are daemon-owned".into(),
            })
        }
        Err(_) => Err(
            CliError::usage(format!("unknown or unreadable workspace `{id}`"))
                .hint("list workspaces with `ownmesh workspace list`"),
        ),
    }
}

fn run_doctor(cli: &Cli, args: &SandboxDoctorArgs) -> Result<CommandOutput, CliError> {
    let caps = probe_host_sandbox();
    let workspace = args
        .test_workspace
        .as_deref()
        .map(|id| check_workspace(cli, id))
        .transpose()?;
    let enforceable = caps.can_enforce();
    let workspace_ok = workspace.as_ref().is_none_or(WorkspaceCheck::passed);
    if args.strict && !(enforceable && workspace_ok) {
        let reason = if enforceable {
            "the tested workspace is not an eligible, readable sandbox root".to_owned()
        } else {
            format!(
                "host sandbox tier is {} ({})",
                tier_name(caps.tier),
                caps.gaps.join("; ")
            )
        };
        return Err(CliError::new(
            "OWNMESH_E_SANDBOX_UNENFORCEABLE",
            format!("sandbox doctor --strict: {reason}"),
            ExitCode::DependencyUnavailable,
        )
        .hint("run `ownmesh sandbox doctor` without --strict for the full report"));
    }
    let json = json!({
        "sandbox": caps,
        "enforceable": enforceable,
        "workspace": workspace.as_ref().map(WorkspaceCheck::to_json),
        "strict": args.strict,
    });
    Ok(CommandOutput::new(
        json,
        render(&caps, workspace.as_ref(), Style::detect()),
    ))
}

fn render(caps: &SandboxCapabilities, workspace: Option<&WorkspaceCheck>, style: Style) -> String {
    let tier = if caps.can_enforce() {
        style.ok(tier_name(caps.tier))
    } else {
        style.warn(tier_name(caps.tier))
    };
    let mut card = Card::new("OS sandbox")
        .field("platform", &caps.platform)
        .field("mechanism", &caps.mechanism)
        .field(
            "landlock ABI",
            caps.landlock_abi
                .map_or("-".to_owned(), |abi| abi.to_string()),
        )
        .field("seccomp", if caps.seccomp_filter { "yes" } else { "no" })
        .field("network", format!("{:?}", caps.network));
    for gap in &caps.gaps {
        card = card.field("gap", gap);
    }
    let mut out = format!("{}\n  tier: {tier}", card.render(style));
    if let Some(check) = workspace {
        let card = match check {
            WorkspaceCheck::NotTested { id, reason } => Card::new("Workspace")
                .field("id", id)
                .field("result", format!("not tested: {reason}")),
            WorkspaceCheck::Checked {
                id,
                root,
                eligible,
                readable,
            } => Card::new("Workspace")
                .field("id", id)
                .field("root", root)
                .field(
                    "sandbox root",
                    if *eligible {
                        "eligible"
                    } else {
                        "rejected (exposes protected trees)"
                    },
                )
                .field("read canary", if *readable { "ok" } else { "failed" }),
        };
        out.push_str("\n\n");
        out.push_str(&card.render(style));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_exec::sandbox::NetworkConfinement;

    fn caps(tier: EnforcementTier) -> SandboxCapabilities {
        SandboxCapabilities {
            platform: "linux".into(),
            mechanism: "landlock+seccomp".into(),
            tier,
            landlock_abi: Some(6),
            seccomp_filter: true,
            network: NetworkConfinement::SocketFamilyAndTcpPorts,
            gaps: vec!["landlock does not mediate chmod".into()],
        }
    }

    #[test]
    fn badge_names_tier_mechanism_and_abi() {
        assert_eq!(
            sandbox_badge(&caps(EnforcementTier::Full)),
            "full (landlock+seccomp, landlock ABI 6)"
        );
    }

    #[test]
    fn only_an_eligible_readable_workspace_passes() {
        let checked = |eligible, readable| WorkspaceCheck::Checked {
            id: "ws".into(),
            root: "/srv/ws".into(),
            eligible,
            readable,
        };
        assert!(checked(true, true).passed());
        assert!(!checked(false, true).passed());
        assert!(!checked(true, false).passed());
        let skipped = WorkspaceCheck::NotTested {
            id: "ws".into(),
            reason: "offline".into(),
        };
        assert!(!skipped.passed(), "untested must not satisfy --strict");
    }

    #[test]
    fn report_lists_gaps_and_workspace_result() {
        let style = Style::detect();
        let text = render(
            &caps(EnforcementTier::Partial),
            Some(&WorkspaceCheck::NotTested {
                id: "ws_x".into(),
                reason: "ownmeshd is not running".into(),
            }),
            style,
        );
        assert!(text.contains("landlock does not mediate chmod"), "{text}");
        assert!(text.contains("not tested"), "{text}");
    }
}
