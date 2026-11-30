//! `[notify]` configuration: privacy-first approval notification settings.
//!
//! Everything is off by default. Targets record only a kind, an id, and a
//! `secret_ref` naming where any credential lives (`keyring:notify/<id>`);
//! endpoint URLs and keys are never written to `config.toml`.

use crate::error::{ConfigError, ConfigResult};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Most targets a configuration may list.
pub const MAX_NOTIFY_TARGETS: usize = 16;
/// `secret_ref` prefix; the full reference is `keyring:notify/<id>`.
pub const NOTIFY_SECRET_REF_PREFIX: &str = "keyring:notify/";

/// Approval notification settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    /// Master switch (default off).
    #[serde(default)]
    pub enabled: bool,
    /// Show OS desktop notifications on this device (default off).
    #[serde(default)]
    pub desktop: bool,
    /// Temporarily silence every target without removing it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    /// Remote delivery targets (credentials referenced, never inlined).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<NotifyTargetConfig>,
}

/// Remote notification delivery mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyTargetKind {
    /// Browser Web Push subscription held by the control plane.
    Webpush,
    /// HTTPS webhook whose URL is stored in the OS keychain.
    Webhook,
}

impl NotifyTargetKind {
    /// Stable wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webpush => "webpush",
            Self::Webhook => "webhook",
        }
    }
}

/// One remote delivery target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyTargetConfig {
    /// Local identifier (`[a-z0-9_-]{1,32}`, never `desktop`).
    pub id: String,
    /// Delivery mechanism.
    pub kind: NotifyTargetKind,
    /// Where the credential lives: exactly `keyring:notify/<id>` when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<String>,
}

impl NotifyTargetConfig {
    /// The canonical `secret_ref` for target `id`.
    #[must_use]
    pub fn secret_ref_for(id: &str) -> String {
        format!("{NOTIFY_SECRET_REF_PREFIX}{id}")
    }
}

/// Target id reserved for the local desktop channel (`notify remove desktop`).
pub const RESERVED_NOTIFY_TARGET_ID: &str = "desktop";

/// True for a usable target id: `[a-z0-9_-]{1,32}` and not
/// [`RESERVED_NOTIFY_TARGET_ID`] in any letter case.
#[must_use]
pub fn valid_notify_target_id(id: &str) -> bool {
    !id.eq_ignore_ascii_case(RESERVED_NOTIFY_TARGET_ID)
        && (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

impl NotifyConfig {
    /// Validate ids, uniqueness, and secret references.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] for the first violation.
    pub fn validate(&self) -> ConfigResult<()> {
        let invalid = |message: String| ConfigError::Validation { message };
        if self.targets.len() > MAX_NOTIFY_TARGETS {
            return Err(invalid(format!(
                "notify.targets: at most {MAX_NOTIFY_TARGETS} targets"
            )));
        }
        let mut seen = HashSet::new();
        for target in &self.targets {
            if !valid_notify_target_id(&target.id) {
                return Err(invalid(format!(
                    "notify.targets: invalid id `{}` (use [a-z0-9_-], 1-32 chars; `{RESERVED_NOTIFY_TARGET_ID}` is reserved)",
                    target.id
                )));
            }
            if !seen.insert(target.id.as_str()) {
                return Err(invalid(format!(
                    "notify.targets: duplicate id `{}`",
                    target.id
                )));
            }
            let expected = NotifyTargetConfig::secret_ref_for(&target.id);
            match (&target.kind, &target.secret_ref) {
                (NotifyTargetKind::Webhook, Some(reference)) if *reference == expected => {}
                (NotifyTargetKind::Webhook, _) => {
                    return Err(invalid(format!(
                        "notify.targets.{}: webhook secret_ref must be `{expected}`",
                        target.id
                    )));
                }
                (NotifyTargetKind::Webpush, None) => {}
                (NotifyTargetKind::Webpush, Some(reference)) if *reference == expected => {}
                (NotifyTargetKind::Webpush, Some(_)) => {
                    return Err(invalid(format!(
                        "notify.targets.{}: secret_ref must be `{expected}`",
                        target.id
                    )));
                }
            }
        }
        Ok(())
    }

    /// True when desktop notifications should be shown.
    #[must_use]
    pub const fn desktop_active(&self) -> bool {
        self.enabled && self.desktop && !self.paused
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn webhook(id: &str, secret_ref: Option<&str>) -> NotifyTargetConfig {
        NotifyTargetConfig {
            id: id.into(),
            kind: NotifyTargetKind::Webhook,
            secret_ref: secret_ref.map(str::to_owned),
        }
    }

    #[test]
    fn defaults_are_all_off() {
        let cfg = NotifyConfig::default();
        assert!(!cfg.enabled && !cfg.desktop && !cfg.paused && cfg.targets.is_empty());
        assert!(!cfg.desktop_active());
        cfg.validate().unwrap();
    }

    #[test]
    fn desktop_requires_enabled_desktop_and_not_paused() {
        let mut cfg = NotifyConfig {
            enabled: true,
            desktop: true,
            ..NotifyConfig::default()
        };
        assert!(cfg.desktop_active());
        cfg.paused = true;
        assert!(!cfg.desktop_active());
    }

    #[test]
    fn webhook_must_reference_its_keyring_slot() {
        let mut cfg = NotifyConfig {
            targets: vec![webhook("ops", Some("keyring:notify/ops"))],
            ..NotifyConfig::default()
        };
        cfg.validate().unwrap();
        for bad in [
            None,
            Some("https://hooks.example/secret"),
            Some("keyring:notify/other"),
        ] {
            cfg.targets = vec![webhook("ops", bad)];
            assert!(cfg.validate().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_bad_and_duplicate_ids() {
        for bad in ["", "Ops", "a b", "a/b", &"x".repeat(33)] {
            let cfg = NotifyConfig {
                targets: vec![webhook(bad, Some(&NotifyTargetConfig::secret_ref_for(bad)))],
                ..NotifyConfig::default()
            };
            assert!(cfg.validate().is_err(), "{bad:?}");
        }
        let dup = webhook("a", Some("keyring:notify/a"));
        let cfg = NotifyConfig {
            targets: vec![dup.clone(), dup],
            ..NotifyConfig::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn desktop_id_is_reserved_in_any_case() {
        for reserved in ["desktop", "Desktop", "DESKTOP"] {
            assert!(!valid_notify_target_id(reserved), "{reserved}");
            for kind in [NotifyTargetKind::Webhook, NotifyTargetKind::Webpush] {
                let cfg = NotifyConfig {
                    targets: vec![NotifyTargetConfig {
                        id: reserved.into(),
                        kind,
                        secret_ref: Some(NotifyTargetConfig::secret_ref_for(reserved)),
                    }],
                    ..NotifyConfig::default()
                };
                let err = cfg.validate().unwrap_err().to_string();
                assert!(err.contains("reserved"), "{reserved}: {err}");
            }
        }
        assert!(valid_notify_target_id("desktop2"));
        assert!(valid_notify_target_id("my-desktop"));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let err = toml::from_str::<NotifyConfig>("enabled = true\nurl = \"https://x\"\n");
        assert!(err.is_err());
    }
}
