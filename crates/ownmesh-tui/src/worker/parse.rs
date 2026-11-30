//! Boundary parsers: untrusted JSON in, bounded and sanitized rows out.
//!
//! A reply whose top-level shape is wrong is an error (never "0 items"),
//! row counts are capped, and every text field becomes a `SafeText`.

use crate::model::{
    ApprovalRow, ApprovalStatus, CheckLevel, CheckRow, DeviceMeta, DeviceRow, DoctorVerdict,
    SessionRow, TransferRow, WorkspaceMeta, WorkspaceRow,
};
use crate::sanitize::SafeText;
use crate::state::{Fault, FaultKind};
use ownmesh_diagnostics::{CheckStatus, DoctorReport};
use serde_json::Value;

/// Rows kept from one list reply.
pub const MAX_ROWS: usize = 500;
/// Devices kept from the control plane (matches the server page size).
pub const MAX_DEVICES: usize = 64;

fn shape_error(what: &str) -> Fault {
    Fault::new(FaultKind::Other, &format!("unexpected {what} reply"))
}

fn rows<'a>(value: &'a Value, key: &str, what: &str) -> Result<&'a [Value], Fault> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| shape_error(what))
}

fn text(row: &Value, key: &str) -> SafeText {
    SafeText::new(row.get(key).and_then(Value::as_str).unwrap_or_default())
}

fn opt_text(row: &Value, key: &str) -> Option<SafeText> {
    row.get(key)
        .and_then(Value::as_str)
        .map(SafeText::new)
        .filter(|t| !t.is_empty())
}

fn opt_i64(row: &Value, key: &str) -> Option<i64> {
    row.get(key).and_then(Value::as_i64)
}

fn opt_u64(row: &Value, key: &str) -> Option<u64> {
    row.get(key).and_then(Value::as_u64)
}

/// Ids the CLI may receive verbatim: `[A-Za-z0-9._:-]{1,128}`.
#[must_use]
pub fn is_plain_token(raw: &str) -> bool {
    (1..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// `approval.list` → rows.
///
/// # Errors
///
/// Returns a fault when the reply has no `approvals` array.
pub fn approvals(value: &Value) -> Result<Vec<ApprovalRow>, Fault> {
    Ok(rows(value, "approvals", "approval.list")?
        .iter()
        .take(MAX_ROWS)
        .map(|row| {
            let raw_id = row.get("id").and_then(Value::as_str).unwrap_or_default();
            let state = text(row, "state");
            ApprovalRow {
                id: SafeText::new(raw_id),
                exact_id: is_plain_token(raw_id).then(|| raw_id.to_owned()),
                capability: text(row, "capability"),
                status: ApprovalStatus::from_wire(state.as_str()),
                state,
                reason: text(row, "reason"),
                created_at: opt_i64(row, "created_at_unix"),
                decided_at: opt_i64(row, "decided_at_unix"),
                expires_at: opt_i64(row, "expires_at_unix"),
                requester: text(row, "requester_principal"),
                rule: opt_text(row, "matched_rule_id"),
            }
        })
        .collect())
}

/// `session.list` → rows.
///
/// # Errors
///
/// Returns a fault when the reply has no `sessions` array.
pub fn sessions(value: &Value) -> Result<Vec<SessionRow>, Fault> {
    Ok(rows(value, "sessions", "session.list")?
        .iter()
        .take(MAX_ROWS)
        .map(|row| {
            let dim = |key| opt_u64(row, key).and_then(|v| u16::try_from(v).ok());
            SessionRow {
                id: text(row, "id"),
                kind: text(row, "kind"),
                state: text(row, "state"),
                title: text(row, "title"),
                size: dim("cols").zip(dim("rows")),
                cwd: opt_text(row, "cwd"),
                workspace: opt_text(row, "workspace_id"),
                host_pid: opt_u64(row, "host_pid").and_then(|v| u32::try_from(v).ok()),
            }
        })
        .collect())
}

/// `ops.workspace.list` → rows plus the enforcement flag.
///
/// # Errors
///
/// Returns a fault when the reply has no `workspaces` array.
pub fn workspaces(value: &Value) -> Result<(Vec<WorkspaceRow>, WorkspaceMeta), Fault> {
    let list = rows(value, "workspaces", "ops.workspace.list")?
        .iter()
        .take(MAX_ROWS)
        .map(|row| WorkspaceRow {
            id: text(row, "id"),
            label: opt_text(row, "label"),
            root: text(row, "root"),
            generation: opt_u64(row, "generation"),
        })
        .collect();
    let enforced = value
        .get("workspace_root_enforcement")
        .and_then(Value::as_bool);
    Ok((list, WorkspaceMeta { enforced }))
}

/// `transfer.list` → rows.
///
/// # Errors
///
/// Returns a fault when the reply has no `transfers` array.
pub fn transfers(value: &Value) -> Result<Vec<TransferRow>, Fault> {
    Ok(rows(value, "transfers", "transfer.list")?
        .iter()
        .take(MAX_ROWS)
        .map(|row| TransferRow {
            plan_id: text(row, "plan_id"),
            source: text(row, "source_workspace_id"),
            destination: text(row, "destination_workspace_id"),
            size_bytes: opt_u64(row, "size_bytes"),
            sha256: opt_text(row, "sha256"),
            state: opt_text(row, "state"),
            received: opt_u64(row, "bytes_received").unwrap_or(0),
        })
        .collect())
}

/// `GET /v1/devices` → rows (first [`MAX_DEVICES`]).
///
/// # Errors
///
/// Returns a fault when the reply has no `devices` array.
pub fn devices(value: &Value) -> Result<(Vec<DeviceRow>, DeviceMeta), Fault> {
    let all = rows(value, "devices", "device list")?;
    let list = all
        .iter()
        .take(MAX_DEVICES)
        .map(|row| DeviceRow {
            id: text(row, "id"),
            name: opt_text(row, "name"),
            enrollment: opt_text(row, "enrollment_status"),
            connection: opt_text(row, "connection_status"),
            version: opt_text(row, "agent_version"),
            last_seen: opt_text(row, "last_seen_at"),
        })
        .collect();
    let meta = DeviceMeta {
        truncated: all.len() > MAX_DEVICES,
        token_not_saved: false,
    };
    Ok((list, meta))
}

/// `ownmesh doctor --json` stdout → checks and a verdict derived from them.
///
/// # Errors
///
/// Returns a fault when stdout is not a doctor report.
pub fn doctor(stdout: &[u8]) -> Result<(Vec<CheckRow>, DoctorVerdict), Fault> {
    let report: DoctorReport =
        serde_json::from_slice(stdout).map_err(|_| shape_error("ownmesh doctor"))?;
    let checks: Vec<CheckRow> = report
        .checks
        .iter()
        .take(MAX_ROWS)
        .map(|check| CheckRow {
            id: SafeText::new(&check.id),
            level: match check.status {
                CheckStatus::Pass => CheckLevel::Pass,
                CheckStatus::Warn => CheckLevel::Warn,
                CheckStatus::Fail => CheckLevel::Fail,
            },
            message: SafeText::new(&check.message),
            detail: check
                .detail
                .as_deref()
                .map(SafeText::new)
                .filter(|d| !d.is_empty()),
        })
        .collect();
    let verdict = if checks.iter().any(|c| c.level == CheckLevel::Fail) {
        DoctorVerdict::Errors
    } else if checks.iter().any(|c| c.level == CheckLevel::Warn) {
        DoctorVerdict::Warnings
    } else {
        DoctorVerdict::Healthy
    };
    Ok((checks, verdict))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wrong_shape_is_an_error_not_an_empty_list() {
        assert!(approvals(&json!({})).is_err());
        assert!(sessions(&json!({"sessions": "nope"})).is_err());
        assert!(workspaces(&json!(null)).is_err());
        assert!(transfers(&json!({"plans": []})).is_err());
        assert!(devices(&json!({})).is_err());
        assert!(doctor(b"not json").is_err());
        assert_eq!(approvals(&json!({"approvals": []})).unwrap().len(), 0);
    }

    #[test]
    fn approval_ids_are_actionable_only_when_plain() {
        let parsed = approvals(&json!({"approvals": [
            {"id": "apr_1", "state": "pending", "capability": "fs.read"},
            {"id": "apr\u{1b}]52;c;eA==\u{7}x", "state": "pending"},
            {"id": "--idempotency-key=attacker-value", "state": "pending"}
        ]}))
        .unwrap();
        assert_eq!(parsed[0].exact_id.as_deref(), Some("apr_1"));
        assert_eq!(parsed[0].status, ApprovalStatus::Pending);
        assert_eq!(parsed[1].exact_id, None);
        assert_eq!(parsed[1].id.as_str(), "aprx");
        assert_eq!(parsed[2].exact_id, None, "'=' is not a plain token");
    }

    #[test]
    fn rows_are_bounded() {
        let many: Vec<Value> = (0..MAX_ROWS + 50)
            .map(|i| json!({"id": format!("s{i}")}))
            .collect();
        assert_eq!(
            sessions(&json!({"sessions": many})).unwrap().len(),
            MAX_ROWS
        );
        let devs: Vec<Value> = (0..70).map(|i| json!({"id": format!("dev_{i}")})).collect();
        let (list, meta) = devices(&json!({"devices": devs})).unwrap();
        assert_eq!(list.len(), MAX_DEVICES);
        assert!(meta.truncated);
    }

    #[test]
    fn doctor_verdict_comes_from_the_checks() {
        let report = json!({
            "schema_version": 1, "version": "x", "outcome": "healthy", "ok": true,
            "checks": [
                {"id": "a", "status": "pass", "message": "fine"},
                {"id": "b", "status": "fail", "message": "\u{1b}[31mbroken"}
            ]
        });
        let (checks, verdict) = doctor(report.to_string().as_bytes()).unwrap();
        assert_eq!(
            verdict,
            DoctorVerdict::Errors,
            "a FAIL is never reported healthy"
        );
        assert_eq!(checks[1].message.as_str(), "broken");
    }

    #[test]
    fn workspace_enforcement_is_optional() {
        let (rows, meta) =
            workspaces(&json!({"workspaces": [{"id": "ws_1", "root": "/w"}]})).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(meta.enforced, None);
    }
}
