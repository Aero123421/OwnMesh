//! Non-destructive persistence of TUI preferences.
//!
//! Only the language, the active instance, and (when explicitly changed) the
//! preset name are written. User-authored `policy.rules`, the
//! `delegate_remote_mcp` choice, other instances, update and telemetry
//! settings all survive untouched. Unreadable files abort the save instead
//! of being replaced with defaults.

use super::local::preset_from_policy;
use crate::i18n::Lang;
use crate::model::SettingsBaseline;
use crate::sanitize::SafeText;
use crate::state::wizard::ConfigWrite;
use crate::state::SetupRequest;
use ownmesh_config::{
    load_config, load_policy, save_config_and_policy_transactional, InstanceConfig, OwnMeshConfig,
    OwnMeshPaths, PolicyFile,
};
use ownmesh_policy::{full_access_has_no_hidden_restrictive_rules, preset_document, AccessPreset};

fn err(context: &str, error: impl std::fmt::Display) -> SafeText {
    SafeText::new(&format!("{context}: {error}"))
}

/// Apply `preset` to `policy`, keeping rules and delegation.
fn set_preset(policy: &mut PolicyFile, preset: AccessPreset) -> Result<(), SafeText> {
    if preset == AccessPreset::Custom {
        return Err(SafeText::new(
            "choose a built-in preset to replace a custom policy",
        ));
    }
    if preset == AccessPreset::FullAccess {
        if !policy.rules.is_empty() {
            return Err(SafeText::new(
                "Full Access cannot keep custom policy rules; remove them with `ownmesh policy` first",
            ));
        }
        if !full_access_has_no_hidden_restrictive_rules(&preset_document(AccessPreset::FullAccess))
        {
            return Err(SafeText::new(
                "Full Access hidden deny detected; refusing to save",
            ));
        }
    }
    policy.preset = Some(preset.wire_name().to_owned());
    Ok(())
}

fn write(
    paths: &OwnMeshPaths,
    config: &OwnMeshConfig,
    policy: &PolicyFile,
) -> Result<SettingsBaseline, SafeText> {
    config.validate().map_err(|e| err("config.toml", e))?;
    policy.validate().map_err(|e| err("policy.toml", e))?;
    save_config_and_policy_transactional(paths, config, policy).map_err(|e| err("save", e))?;
    // Read back: success is claimed only for what is actually on disk.
    let config = load_config(paths).map_err(|e| err("config.toml", e))?;
    let policy = load_policy(paths).map_err(|e| err("policy.toml", e))?;
    Ok(SettingsBaseline {
        lang: Lang::parse(&config.lang),
        preset: preset_from_policy(policy.preset.as_deref()),
        custom_rules: policy.rules.len(),
        delegate_remote_mcp: policy.delegate_remote_mcp,
    })
}

/// Settings save: language always, preset only when `preset` is `Some`.
///
/// # Errors
///
/// Unreadable config/policy, validation failures, and refused presets.
pub fn save_settings(
    paths: &OwnMeshPaths,
    lang: Lang,
    preset: Option<AccessPreset>,
) -> Result<SettingsBaseline, SafeText> {
    let mut config = load_config(paths).map_err(|e| err("config.toml", e))?;
    let mut policy = load_policy(paths).map_err(|e| err("policy.toml", e))?;
    paths.ensure_layout().map_err(|e| err("layout", e))?;
    lang.bcp47().clone_into(&mut config.lang);
    if let Some(preset) = preset {
        set_preset(&mut policy, preset)?;
    }
    let saved = write(paths, &config, &policy)?;
    if saved.lang != lang || preset.is_some_and(|p| p != saved.preset) {
        return Err(SafeText::new("settings did not persist as requested"));
    }
    Ok(saved)
}

/// Point the config at `url`, reusing a matching or the active instance.
fn activate_instance(config: &mut OwnMeshConfig, url: String) {
    if let Some(id) = config
        .instances
        .iter()
        .find(|i| i.base_url.trim_end_matches('/') == url)
        .map(|i| i.id.clone())
    {
        config.active_instance = Some(id);
        return;
    }
    let target = config
        .active_instance
        .clone()
        .filter(|id| config.instances.iter().any(|i| &i.id == id))
        .unwrap_or_else(|| "default".to_owned());
    match config.instances.iter_mut().find(|i| i.id == target) {
        Some(instance) => instance.base_url = url,
        None => config.instances.push(InstanceConfig {
            id: target.clone(),
            base_url: url,
            display_name: None,
        }),
    }
    config.active_instance = Some(target);
}

/// Write the wizard's configuration part (language, server, preset).
///
/// # Errors
///
/// Same as [`save_settings`], plus URL validation.
pub fn apply_setup_request(paths: &OwnMeshPaths, request: &SetupRequest) -> Result<(), SafeText> {
    if request.config == ConfigWrite::Keep {
        return Ok(());
    }
    let url = ownmesh_config::validate_control_plane_base_url(&request.control_plane_url)
        .map_err(|e| err("control-plane URL", e))?;
    let mut config = load_config(paths).map_err(|e| err("config.toml", e))?;
    let mut policy = load_policy(paths).map_err(|e| err("policy.toml", e))?;
    paths.ensure_layout().map_err(|e| err("layout", e))?;
    request.lang.bcp47().clone_into(&mut config.lang);
    activate_instance(&mut config, url);
    if request.config == ConfigWrite::PreferencesAndPreset {
        set_preset(&mut policy, request.preset)?;
    }
    write(paths, &config, &policy).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownmesh_config::save_policy;
    use ownmesh_policy::{Decision, PolicyRule};
    use tempfile::tempdir;

    fn rule() -> PolicyRule {
        PolicyRule {
            id: "rule_keep_custom".into(),
            decision: Decision::Deny,
            priority: 10,
            capability: "command.*".into(),
            when_elevated: None,
            when_kind: None,
            path_prefix: None,
            program_equals: None,
            when_tag: None,
            description: None,
        }
    }

    fn seeded(preset: &str) -> (tempfile::TempDir, OwnMeshPaths) {
        let dir = tempdir().unwrap();
        let paths = OwnMeshPaths::for_base(dir.path());
        paths.ensure_layout().unwrap();
        save_policy(
            &paths,
            &PolicyFile {
                schema_version: 1,
                preset: Some(preset.into()),
                delegate_remote_mcp: true,
                rules: vec![rule()],
            },
        )
        .unwrap();
        (dir, paths)
    }

    #[test]
    fn settings_save_preserves_rules_and_remote_mcp_delegation() {
        let (_dir, paths) = seeded("recommended");
        let saved = save_settings(&paths, Lang::JaJp, Some(AccessPreset::Developer)).unwrap();
        assert_eq!(saved.preset, AccessPreset::Developer);
        let policy = load_policy(&paths).unwrap();
        assert_eq!(
            policy.rules,
            vec![rule()],
            "custom rules must survive a save"
        );
        assert!(policy.delegate_remote_mcp, "delegation must survive a save");
        assert_eq!(load_config(&paths).unwrap().lang, "ja-JP");
    }

    #[test]
    fn full_access_with_rules_is_refused_and_nothing_changes() {
        let (_dir, paths) = seeded("recommended");
        let before = load_policy(&paths).unwrap();
        assert!(save_settings(&paths, Lang::EnUs, Some(AccessPreset::FullAccess)).is_err());
        assert_eq!(load_policy(&paths).unwrap(), before);
    }

    #[test]
    fn language_only_save_keeps_a_custom_policy() {
        let (_dir, paths) = seeded("custom");
        let saved = save_settings(&paths, Lang::RuRu, None).unwrap();
        assert_eq!(saved.preset, AccessPreset::Custom);
        assert_eq!(load_policy(&paths).unwrap().rules.len(), 1);
    }

    #[test]
    fn unreadable_config_aborts_instead_of_overwriting() {
        let (_dir, paths) = seeded("recommended");
        std::fs::write(paths.config_file(), "[[[ not toml").unwrap();
        assert!(save_settings(&paths, Lang::EnUs, None).is_err());
        assert_eq!(
            std::fs::read_to_string(paths.config_file()).unwrap(),
            "[[[ not toml"
        );
    }

    #[test]
    fn wizard_persists_every_built_in_preset() {
        for preset in crate::state::wizard::PRESET_CHOICES {
            let dir = tempdir().unwrap();
            let paths = OwnMeshPaths::for_base(dir.path());
            let request = SetupRequest {
                control_plane_url: "https://mesh.example.test".into(),
                lang: Lang::JaJp,
                preset,
                config: ConfigWrite::PreferencesAndPreset,
                identity: crate::state::wizard::Identity::Keep,
                install_agent: false,
            };
            apply_setup_request(&paths, &request).unwrap();
            assert_eq!(
                load_policy(&paths).unwrap().preset.as_deref(),
                Some(preset.wire_name())
            );
            let config = load_config(&paths).unwrap();
            assert_eq!(config.lang, "ja-JP");
            assert_eq!(config.active_instance.as_deref(), Some("default"));
        }
    }

    #[test]
    fn repair_without_configure_changes_nothing() {
        let (_dir, paths) = seeded("custom");
        let config_before = load_config(&paths).unwrap();
        let policy_before = load_policy(&paths).unwrap();
        let request = SetupRequest {
            control_plane_url: "https://mesh.example.test".into(),
            lang: Lang::EnUs,
            preset: AccessPreset::Custom,
            config: ConfigWrite::Keep,
            identity: crate::state::wizard::Identity::LoginAndEnroll,
            install_agent: true,
        };
        apply_setup_request(&paths, &request).unwrap();
        assert_eq!(load_config(&paths).unwrap(), config_before);
        assert_eq!(load_policy(&paths).unwrap(), policy_before);
    }
}
