//! Local, non-secret observations and consented directory repairs.

use crate::i18n::Lang;
use crate::model::{CustodyFinding, LocalSnapshot, SettingsBaseline};
use crate::sanitize::SafeText;
use ownmesh_config::{load_config, load_policy, OwnMeshConfig, OwnMeshPaths};
use ownmesh_ipc::{CustodyAncestorIssue, CustodyIssueKind};
use ownmesh_policy::AccessPreset;
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Active control-plane URL, validated; anything invalid counts as unset.
fn active_url(config: &OwnMeshConfig) -> Option<String> {
    let id = config.active_instance.as_ref()?;
    let instance = config.instances.iter().find(|i| &i.id == id)?;
    ownmesh_config::validate_control_plane_base_url(instance.base_url.trim()).ok()
}

fn read_json(path: &Path) -> Option<Value> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

/// Unknown preset names are shown as Custom, never as a guessed built-in.
#[must_use]
pub fn preset_from_policy(name: Option<&str>) -> AccessPreset {
    name.map_or(
        Some(AccessPreset::Recommended),
        AccessPreset::from_wire_name,
    )
    .unwrap_or(AccessPreset::Custom)
}

/// Read config, policy, auth-session metadata, and service markers.
/// No keychain access, no network.
#[must_use]
pub fn load_snapshot(paths: &OwnMeshPaths) -> LocalSnapshot {
    let config = load_config(paths);
    let policy = load_policy(paths);
    let server_url = config.as_ref().ok().and_then(active_url);
    let session = read_json(&paths.state_dir.join("auth_session.json"));
    let issuer = session
        .as_ref()
        .and_then(|s| s.get("issuer"))
        .and_then(Value::as_str)
        .map(|issuer| issuer.trim().trim_end_matches('/'));
    let matches_server = matches!((server_url.as_deref(), issuer), (Some(a), Some(b)) if a == b);
    let account_present = matches_server
        && session
            .as_ref()
            .and_then(|s| s.get("has_refresh_token"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let device_id = session
        .as_ref()
        .filter(|_| matches_server)
        .and_then(|s| s.get("device_id"))
        .and_then(Value::as_str)
        .map(SafeText::new)
        .filter(|id| !id.is_empty());
    let service_installed = read_json(&paths.state_dir.join("service").join("user-service.json"))
        .and_then(|v| v.get("installed").and_then(Value::as_bool))
        .unwrap_or(false);
    let settings = match (&config, &policy) {
        (Ok(config), Ok(policy)) => Ok(SettingsBaseline {
            lang: Lang::parse(&config.lang),
            preset: preset_from_policy(policy.preset.as_deref()),
            custom_rules: policy.rules.len(),
            delegate_remote_mcp: policy.delegate_remote_mcp,
        }),
        (Err(error), _) => Err(SafeText::new(&format!("config.toml: {error}"))),
        (_, Err(error)) => Err(SafeText::new(&format!("policy.toml: {error}"))),
    };
    LocalSnapshot {
        server_url,
        account_present,
        device_id,
        service_installed,
        settings,
    }
}

fn custody_roots(paths: &OwnMeshPaths) -> [(&'static str, &Path); 3] {
    [
        ("config", paths.config_dir.as_path()),
        ("state", paths.state_dir.as_path()),
        ("runtime", paths.runtime_dir.as_path()),
    ]
}

fn finding(layout: &str, issue: &CustodyAncestorIssue, uid: u32) -> CustodyFinding {
    CustodyFinding {
        layout: SafeText::new(layout),
        path: SafeText::new(&issue.path.display().to_string()),
        mode: issue.unix_mode(),
        uid: issue.uid,
        owned_replaceable: issue.kind == CustodyIssueKind::ReplacementPermitted && issue.uid == uid,
        remediation: SafeText::new(&issue.remediation(uid)),
    }
}

/// Ancestors of the config, state, and runtime directories that would stop
/// the Agent from starting.
///
/// # Errors
///
/// Returns the sanitized inspection error.
pub fn inspect_custody(paths: &OwnMeshPaths) -> Result<Vec<CustodyFinding>, SafeText> {
    let uid = ownmesh_ipc::process_euid();
    ownmesh_ipc::inspect_layout_custody(&custody_roots(paths))
        .map(|issues| {
            issues
                .iter()
                .map(|(layout, issue)| finding(layout, issue, uid))
                .collect()
        })
        .map_err(|error| SafeText::new(&error.to_string()))
}

/// Remove group/other write from listed ancestors this user owns (never
/// recursive, never another user's directory), then re-inspect.
///
/// # Errors
///
/// Returns the sanitized error of the first path that could not be changed.
pub fn repair_custody(paths: &OwnMeshPaths) -> Result<Vec<CustodyFinding>, SafeText> {
    let uid = ownmesh_ipc::process_euid();
    let issues = ownmesh_ipc::inspect_layout_custody(&custody_roots(paths))
        .map_err(|error| SafeText::new(&error.to_string()))?;
    for (_, issue) in issues {
        if issue.kind == CustodyIssueKind::ReplacementPermitted && issue.uid == uid {
            ownmesh_ipc::clear_group_other_write(&issue.path)
                .map_err(|error| SafeText::new(&format!("{}: {error}", issue.path.display())))?;
        }
    }
    inspect_custody(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn fresh_layout_has_no_server_account_or_device() {
        let dir = tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        let snapshot = load_snapshot(&paths);
        assert_eq!(snapshot.server_url, None);
        assert!(!snapshot.account_present);
        assert_eq!(snapshot.device_id, None);
        assert_eq!(snapshot.settings.unwrap().preset, AccessPreset::Recommended);
    }

    #[test]
    fn unreadable_policy_is_an_error_not_a_default() {
        let dir = tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        paths.ensure_layout().unwrap();
        fs::write(paths.policy_file(), "this is = = not toml").unwrap();
        assert!(load_snapshot(&paths).settings.is_err());
    }

    #[test]
    fn unknown_preset_names_are_custom() {
        assert_eq!(
            preset_from_policy(Some("developer")),
            AccessPreset::Developer
        );
        assert_eq!(preset_from_policy(Some("mystery")), AccessPreset::Custom);
        assert_eq!(preset_from_policy(None), AccessPreset::Recommended);
    }

    #[cfg(unix)]
    #[test]
    fn repair_changes_only_owned_group_writable_ancestors() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        paths.ensure_layout().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o775)).unwrap();
        let findings = inspect_custody(&paths).unwrap();
        assert!(findings.iter().any(|f| f.owned_replaceable), "{findings:?}");
        let mode = || fs::metadata(dir.path()).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(), 0o775, "inspection must not chmod");
        let remaining = repair_custody(&paths).unwrap();
        assert!(
            remaining.iter().all(|f| !f.owned_replaceable),
            "{remaining:?}"
        );
        assert_eq!(mode(), 0o755);
    }
}
