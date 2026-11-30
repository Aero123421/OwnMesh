//! `ownmesh audit verify`: offline verification of the hash-chained audit log.
//!
//! Reads `audit.jsonl` and its rotated predecessors (`audit.jsonl.1`, ...)
//! written by the daemon's `AuditChainWriter` and recomputes every record
//! hash and `prev` link. Any edited, inserted, removed, or reordered record
//! fails with a non-zero exit. No daemon or network is involved.

use crate::cli::{AuditCmd, Cli};
use crate::output::{finish, Card, CliError, CommandOutput, Style};
use ownmesh_config::OwnMeshPaths;
use ownmesh_domain::ExitCode;
use ownmesh_logs::{verify_audit_chain, AuditChainReport};
use serde_json::json;
use std::path::{Path, PathBuf};

const ACTIVE_FILE: &str = "audit.jsonl";

pub fn dispatch_audit(cli: &Cli, cmd: &AuditCmd) -> Result<(), ExitCode> {
    match cmd {
        AuditCmd::Verify { path } => finish(cli, run_verify(path.as_deref())),
    }
}

fn default_dir() -> Result<PathBuf, CliError> {
    OwnMeshPaths::discover()
        .map(|paths| paths.state_dir.join("logs"))
        .map_err(|err| CliError::usage(format!("config path error: {err}")))
}

fn run_verify(path: Option<&Path>) -> Result<CommandOutput, CliError> {
    let dir = match path {
        Some(dir) => dir.to_path_buf(),
        None => default_dir()?,
    };
    let report = verify_dir(&dir)?;
    let json = json!({
        "path": dir.display().to_string(),
        "verified": true,
        "records": report.records,
        "files": report.files,
        "first_seq": report.first_seq,
        "last_seq": report.last_seq,
        "last_hash": report.last_hash,
        "anchored_at_genesis": report.anchored_at_genesis,
    });
    let anchor = if report.anchored_at_genesis {
        "genesis".to_owned()
    } else {
        format!("seq {} (older records rotated away)", report.first_seq)
    };
    let style = Style::detect();
    let human = Card::new(&format!("Audit chain {}", style.ok("verified")))
        .field("path", dir.display().to_string())
        .field("records", report.records.to_string())
        .field("files", report.files.to_string())
        .field("anchored at", anchor)
        .field("head", &report.last_hash)
        .render(style);
    Ok(CommandOutput::new(json, human))
}

fn verify_dir(dir: &Path) -> Result<AuditChainReport, CliError> {
    let active = dir.join(ACTIVE_FILE);
    let report = verify_audit_chain(&active).map_err(|err| {
        CliError::new(
            "OWNMESH_E_AUDIT_CHAIN_BROKEN",
            format!("audit chain verification failed: {err}"),
            ExitCode::Conflict,
        )
        .hint("the audit log was modified, truncated, or a rotated file is missing; preserve it for investigation")
    })?;
    if report.files == 0 {
        return Err(
            CliError::usage(format!("no audit log found in {}", dir.display()))
                .hint("pass --path <dir> pointing at the daemon's logs directory"),
        );
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_logs::AuditChainWriter;

    fn write_chain(dir: &Path, events: usize) {
        let mut writer = AuditChainWriter::open(dir.join(ACTIVE_FILE)).unwrap();
        for n in 0..events {
            writer.append(&json!({ "event": "test", "n": n })).unwrap();
        }
    }

    #[test]
    fn intact_chain_verifies() {
        let dir = tempfile::tempdir().unwrap();
        write_chain(dir.path(), 3);
        let report = verify_dir(dir.path()).unwrap();
        assert_eq!(report.records, 3);
        assert!(report.anchored_at_genesis);
    }

    #[test]
    fn edited_record_fails_with_conflict_exit() {
        let dir = tempfile::tempdir().unwrap();
        write_chain(dir.path(), 3);
        let file = dir.path().join(ACTIVE_FILE);
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replacen("\\\"n\\\":1", "\\\"n\\\":7", 1)).unwrap();
        let err = verify_dir(dir.path()).unwrap_err();
        assert_eq!(err.exit_code(), ExitCode::Conflict);
    }

    #[test]
    fn removed_record_breaks_the_chain() {
        let dir = tempfile::tempdir().unwrap();
        write_chain(dir.path(), 3);
        let file = dir.path().join(ACTIVE_FILE);
        let text = std::fs::read_to_string(&file).unwrap();
        let kept: Vec<&str> = text
            .lines()
            .enumerate()
            .filter(|(i, _)| *i != 1)
            .map(|(_, l)| l)
            .collect();
        std::fs::write(&file, format!("{}\n", kept.join("\n"))).unwrap();
        assert!(verify_dir(dir.path()).is_err());
    }

    #[test]
    fn missing_log_is_a_usage_error_not_a_pass() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            verify_dir(dir.path()).unwrap_err().exit_code(),
            ExitCode::UsageConfig
        );
    }
}
