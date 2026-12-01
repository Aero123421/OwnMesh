//! Setup wizard: pure step machine plus the exact request it hands off.

use crate::i18n::Lang;
use crate::sanitize::SafeText;
use ownmesh_policy::AccessPreset;

/// Largest server URL the input accepts (bytes).
pub const MAX_URL_BYTES: usize = 2_048;

/// Built-in presets the wizard and settings offer, in display order.
pub const PRESET_CHOICES: [AccessPreset; 5] = [
    AccessPreset::WorkspaceOnly,
    AccessPreset::Recommended,
    AccessPreset::Developer,
    AccessPreset::FullUserAccess,
    AccessPreset::FullAccess,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardStep {
    Welcome,
    Server,
    Language,
    Preset,
    Confirm,
    /// Custody inspection or config write in flight.
    Preparing,
    Done,
}

impl WizardStep {
    #[must_use]
    pub fn next(self) -> Self {
        match self {
            Self::Welcome => Self::Server,
            Self::Server => Self::Language,
            Self::Language => Self::Preset,
            Self::Preset | Self::Confirm => Self::Confirm,
            Self::Preparing => Self::Preparing,
            Self::Done => Self::Done,
        }
    }

    #[must_use]
    pub fn back(self) -> Self {
        match self {
            Self::Welcome | Self::Server => Self::Welcome,
            Self::Language => Self::Server,
            Self::Preset => Self::Language,
            Self::Confirm | Self::Preparing | Self::Done => Self::Preset,
        }
    }
}

/// What actually happened. Only `Complete` may be shown as success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupOutcome {
    /// Every requested step exited successfully.
    Complete,
    /// Login/enrollment succeeded but the Agent service could not start.
    /// Carries sanitized stderr/diagnostic detail when available.
    AgentUnavailable(SafeText),
    /// A step failed; nothing is claimed as done.
    Failed(SafeText),
    /// Interrupted by the user (Ctrl+C) or a signal.
    Cancelled,
}

/// What the request writes to `config.toml` / `policy.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigWrite {
    Keep,
    /// Language and active server only.
    Preferences,
    /// Preferences plus a new preset name (rules are kept).
    PreferencesAndPreset,
}

/// Identity steps. A new login always re-enrolls: both are issuer-bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    Keep,
    Enroll,
    LoginAndEnroll,
}

/// Exact setup/repair work handed to the sibling `ownmesh` CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupRequest {
    pub control_plane_url: String,
    pub lang: Lang,
    pub preset: AccessPreset,
    pub config: ConfigWrite,
    pub identity: Identity,
    pub install_agent: bool,
}

impl SetupRequest {
    /// Steps that need the terminal (browser/device-code login, service).
    #[must_use]
    pub fn is_interactive(&self) -> bool {
        self.identity != Identity::Keep || self.install_agent
    }
}

/// Credentials already recorded for the configured server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enrollment {
    Missing,
    Account,
    AccountAndDevice,
}

/// Local observations the request is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetupStatus {
    pub enrollment: Enrollment,
    /// Agent answering and installed as a service.
    pub agent_ready: bool,
}

/// In-progress wizard selections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizardState {
    pub step: WizardStep,
    pub url: String,
    pub lang: Lang,
    original_lang: Lang,
    preset_idx: usize,
    original_preset: AccessPreset,
    preset_changed: bool,
    pub error: Option<SafeText>,
    pub outcome: Option<SetupOutcome>,
}

impl WizardState {
    #[must_use]
    pub fn new(lang: Lang, preset: AccessPreset, url: Option<&str>) -> Self {
        Self {
            step: WizardStep::Welcome,
            url: url.unwrap_or_default().to_owned(),
            lang,
            original_lang: lang,
            preset_idx: PRESET_CHOICES
                .iter()
                .position(|p| *p == preset)
                .unwrap_or(1),
            original_preset: preset,
            preset_changed: false,
            error: None,
            outcome: None,
        }
    }

    /// A wizard opened directly on its result page.
    #[must_use]
    pub fn finished(lang: Lang, outcome: SetupOutcome) -> Self {
        Self {
            step: WizardStep::Done,
            outcome: Some(outcome),
            ..Self::new(lang, AccessPreset::Recommended, None)
        }
    }

    #[must_use]
    pub fn lang_index(&self) -> usize {
        Lang::ALL.iter().position(|l| *l == self.lang).unwrap_or(0)
    }

    /// Highlighted preset row, `None` while an unlisted preset is preserved.
    #[must_use]
    pub fn preset_cursor(&self) -> Option<usize> {
        (self.preset_changed || PRESET_CHOICES.contains(&self.original_preset))
            .then_some(self.preset_idx)
    }

    /// True while a Custom policy is kept untouched.
    #[must_use]
    pub fn keeps_custom(&self) -> bool {
        self.preset_cursor().is_none()
    }

    #[must_use]
    pub fn selected_preset(&self) -> AccessPreset {
        if self.keeps_custom() {
            return self.original_preset;
        }
        PRESET_CHOICES
            .get(self.preset_idx)
            .copied()
            .unwrap_or(AccessPreset::Recommended)
    }

    pub fn cycle_lang(&mut self, forward: bool) {
        self.lang = cycle(&Lang::ALL, self.lang_index(), forward);
    }

    pub fn cycle_preset(&mut self, forward: bool) {
        let n = PRESET_CHOICES.len();
        self.preset_idx = if forward {
            (self.preset_idx + 1) % n
        } else {
            (self.preset_idx + n - 1) % n
        };
        self.preset_changed = true;
    }

    /// Append typed or pasted URL text, sanitized like any untrusted text.
    pub fn push_url_text(&mut self, text: &str) {
        // Whole escape sequences go, not just their introducers, so a pasted
        // OSC 52 / OSC 8 body never shows up in the input line.
        for ch in crate::sanitize::sanitize(text, MAX_URL_BYTES).chars() {
            if self.url.len() + ch.len_utf8() > MAX_URL_BYTES {
                break;
            }
            self.url.push(ch);
        }
        self.error = None;
    }

    /// Validate and bind the request to the observed local state.
    ///
    /// Changing the control plane forces a fresh login and enrollment
    /// because both credentials are issuer-bound.
    ///
    /// # Errors
    ///
    /// Returns the sanitized URL validation error.
    pub fn build_request(
        &self,
        current_url: Option<&str>,
        status: SetupStatus,
    ) -> Result<SetupRequest, SafeText> {
        let url = ownmesh_config::validate_control_plane_base_url(self.url.trim())
            .map_err(|error| SafeText::new(&error.to_string()))?;
        let issuer_changed =
            current_url.is_none_or(|current| current.trim().trim_end_matches('/') != url);
        let identity = match status.enrollment {
            _ if issuer_changed => Identity::LoginAndEnroll,
            Enrollment::Missing => Identity::LoginAndEnroll,
            Enrollment::Account => Identity::Enroll,
            Enrollment::AccountAndDevice => Identity::Keep,
        };
        let config = if self.original_preset != self.selected_preset() {
            ConfigWrite::PreferencesAndPreset
        } else if issuer_changed || self.original_lang != self.lang {
            ConfigWrite::Preferences
        } else {
            ConfigWrite::Keep
        };
        Ok(SetupRequest {
            control_plane_url: url,
            lang: self.lang,
            preset: self.selected_preset(),
            config,
            identity,
            install_agent: !status.agent_ready,
        })
    }
}

/// Step `current` through `items` with wrap-around.
#[must_use]
pub fn cycle<T: Copy>(items: &[T], current: usize, forward: bool) -> T {
    let n = items.len();
    let index = if forward {
        (current + 1) % n
    } else {
        (current + n - 1) % n
    };
    items[index]
}

#[cfg(test)]
mod tests {
    use super::*;

    const READY: SetupStatus = SetupStatus {
        enrollment: Enrollment::AccountAndDevice,
        agent_ready: true,
    };

    #[test]
    fn setup_request_reauthenticates_only_when_the_issuer_changes() {
        let mut wizard = WizardState::new(
            Lang::JaJp,
            AccessPreset::FullUserAccess,
            Some("https://mesh.example.test"),
        );
        let repair = wizard
            .build_request(
                Some("https://mesh.example.test"),
                SetupStatus {
                    agent_ready: false,
                    ..READY
                },
            )
            .unwrap();
        assert_eq!(repair.identity, Identity::Keep);
        assert!(repair.install_agent);
        wizard.url = "https://other.example.test/".into();
        let moved = wizard
            .build_request(Some("https://mesh.example.test"), READY)
            .unwrap();
        assert_eq!(moved.identity, Identity::LoginAndEnroll);
        assert!(!moved.install_agent);
        let device_only = wizard
            .build_request(
                Some("https://other.example.test"),
                SetupStatus {
                    enrollment: Enrollment::Account,
                    ..READY
                },
            )
            .unwrap();
        assert_eq!(device_only.identity, Identity::Enroll);
        assert_eq!(moved.control_plane_url, "https://other.example.test");
    }

    #[test]
    fn unlisted_presets_are_preserved_unless_changed() {
        let wizard = WizardState::new(
            Lang::EnUs,
            AccessPreset::Custom,
            Some("https://m.example.test"),
        );
        assert_eq!(wizard.selected_preset(), AccessPreset::Custom);
        assert!(wizard.keeps_custom());
        let mut changed = wizard.clone();
        changed.cycle_preset(true);
        assert_ne!(changed.selected_preset(), AccessPreset::Custom);
        let developer = WizardState::new(Lang::EnUs, AccessPreset::Developer, None);
        assert_eq!(developer.selected_preset(), AccessPreset::Developer);
        assert!(
            !developer.keeps_custom(),
            "Developer is a listed preset now"
        );
    }

    #[test]
    fn returning_to_the_original_preset_does_not_replace_policy() {
        let mut wizard = WizardState::new(
            Lang::EnUs,
            AccessPreset::Recommended,
            Some("https://m.example.test"),
        );
        wizard.cycle_preset(true);
        wizard.cycle_preset(false);
        let request = wizard
            .build_request(Some("https://m.example.test"), READY)
            .unwrap();
        assert_eq!(request.preset, AccessPreset::Recommended);
        assert_eq!(request.config, ConfigWrite::Keep);
        assert!(!request.is_interactive());
    }

    #[test]
    fn adding_a_server_does_not_replace_an_existing_policy() {
        let mut wizard = WizardState::new(Lang::EnUs, AccessPreset::Recommended, None);
        wizard.push_url_text("https://mesh.example.test");
        let request = wizard
            .build_request(
                None,
                SetupStatus {
                    enrollment: Enrollment::Missing,
                    agent_ready: false,
                },
            )
            .unwrap();
        assert_eq!(request.config, ConfigWrite::Preferences);
        assert_eq!(request.identity, Identity::LoginAndEnroll);
    }

    #[test]
    fn pasted_url_drops_controls_and_respects_the_byte_cap() {
        let mut wizard = WizardState::new(Lang::EnUs, AccessPreset::Recommended, None);
        wizard.push_url_text("https://a\u{1b}[2J.example\u{202E}.test\u{1b}]52;c;eA==\u{7}");
        assert_eq!(wizard.url, "https://a.example.test");
        wizard.push_url_text(&"x".repeat(MAX_URL_BYTES * 2));
        assert_eq!(wizard.url.len(), MAX_URL_BYTES);
    }
}
