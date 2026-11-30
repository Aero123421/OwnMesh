//! A/B release slots with trial boots, automatic rollback, and quarantine.
//!
//! Layout under the slot root:
//!
//! ```text
//! slots/v1.2.0/<binaries>      committed N-1 (retained for rollback)
//! slots/v1.3.0/<binaries>      active (trial or committed)
//! slots.json                   durable state machine
//! ```
//!
//! A newly activated slot starts in `trial`. Every boot is counted *before*
//! the binary runs, so a crash counts as a failed boot without any cleanup
//! code running. A trial that stays healthy for [`TRIAL_COMMIT_AFTER`] becomes
//! `committed`. When [`MAX_TRIAL_BOOTS`] trial boots never reached commit, the
//! next boot rolls back to the retained slot and quarantines the bad version;
//! a quarantined version is refused on any later install.

#![forbid(unsafe_code)]

use crate::semver_util::parse_version;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

/// Healthy runtime after which a trial slot is committed.
pub const TRIAL_COMMIT_AFTER: Duration = Duration::from_secs(120);
/// Trial boots allowed before automatic rollback.
pub const MAX_TRIAL_BOOTS: u32 = 3;

const STATE_FILE: &str = "slots.json";
const SLOTS_DIR: &str = "slots";
const STATE_SCHEMA: u32 = 1;

/// Slot manager failures (fail closed; state is never half-written).
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SlotError {
    /// The version failed a previous trial and must not be reinstalled.
    #[error("version {0} is quarantined after failed trial boots")]
    Quarantined(String),
    /// Version label is not strict semver (also blocks path traversal).
    #[error("invalid slot version '{0}'")]
    InvalidVersion(String),
    /// Persisted state is unreadable or inconsistent.
    #[error("slot state corrupt: {0}")]
    CorruptState(String),
    /// Filesystem failure.
    #[error("slot io: {0}")]
    Io(String),
}

/// Lifecycle phase of the active slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "phase")]
pub enum SlotPhase {
    /// Not yet proven healthy; `boots` trial boots have started.
    Trial {
        /// Trial boots started so far.
        boots: u32,
    },
    /// Proven healthy; never rolled back automatically.
    Committed,
}

/// The slot the supervisor should run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSlot {
    /// Semver of the slot (`1.3.0`).
    pub version: String,
    /// Trial / committed phase.
    #[serde(flatten)]
    pub phase: SlotPhase,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
struct SlotState {
    schema_version: u32,
    active: Option<ActiveSlot>,
    /// Retained committed N-1 slot used for rollback.
    previous: Option<String>,
    #[serde(default)]
    quarantined_versions: BTreeSet<String>,
}

/// What the supervisor must do on this boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootDecision {
    /// Run `version` from `dir`; `trial` is true until committed.
    Run {
        /// Version to run.
        version: String,
        /// Slot directory holding the binaries.
        dir: PathBuf,
        /// Whether this is still a trial boot.
        trial: bool,
    },
    /// The trial exhausted its boots: rolled back and quarantined.
    RolledBack {
        /// Quarantined bad version.
        quarantined: String,
        /// Restored version (`None` when no N-1 slot existed).
        restored: Option<String>,
    },
    /// No slot is installed.
    Empty,
}

/// Durable A/B slot state machine rooted at one directory.
#[derive(Debug)]
pub struct SlotManager {
    root: PathBuf,
    state: SlotState,
}

impl SlotManager {
    /// Open (or initialize) slot state under `root`.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError`] when existing state is unreadable.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, SlotError> {
        let root = root.into();
        let path = root.join(STATE_FILE);
        let state = match fs::read(&path) {
            Ok(bytes) => {
                let state: SlotState = serde_json::from_slice(&bytes)
                    .map_err(|err| SlotError::CorruptState(err.to_string()))?;
                if state.schema_version != STATE_SCHEMA {
                    return Err(SlotError::CorruptState("unknown schema_version".into()));
                }
                state
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => SlotState {
                schema_version: STATE_SCHEMA,
                ..SlotState::default()
            },
            Err(err) => return Err(SlotError::Io(format!("read {}: {err}", path.display()))),
        };
        Ok(Self { root, state })
    }

    /// Active slot, if any.
    #[must_use]
    pub fn active(&self) -> Option<&ActiveSlot> {
        self.state.active.as_ref()
    }

    /// Retained N-1 version, if any.
    #[must_use]
    pub fn previous(&self) -> Option<&str> {
        self.state.previous.as_deref()
    }

    /// True when `version` was quarantined by a failed trial.
    #[must_use]
    pub fn is_quarantined(&self, version: &str) -> bool {
        self.state.quarantined_versions.contains(version)
    }

    /// Directory for `version` (`slots/vX.Y.Z`).
    ///
    /// # Errors
    ///
    /// Returns [`SlotError::InvalidVersion`] for non-semver labels.
    pub fn slot_dir(&self, version: &str) -> Result<PathBuf, SlotError> {
        let parsed =
            parse_version(version).map_err(|_| SlotError::InvalidVersion(version.to_owned()))?;
        if parsed.to_string() != version {
            return Err(SlotError::InvalidVersion(version.to_owned()));
        }
        Ok(self.root.join(SLOTS_DIR).join(format!("v{version}")))
    }

    /// Write `binaries` (mode `0755` on Unix) into a fresh `slots/vX.Y.Z/`
    /// and activate it as a trial. The previously committed slot is retained
    /// as N-1; older slots are pruned.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError::Quarantined`] for a quarantined version, and
    /// [`SlotError::Io`] for an unsafe binary name, a symlink at the slot
    /// path, or a filesystem failure.
    pub fn install_trial(
        &mut self,
        version: &str,
        binaries: &BTreeMap<String, Vec<u8>>,
    ) -> Result<PathBuf, SlotError> {
        if self.is_quarantined(version) {
            return Err(SlotError::Quarantined(version.to_owned()));
        }
        let dir = self.slot_dir(version)?;
        if let Some(name) = binaries.keys().find(|name| !is_safe_binary_name(name)) {
            return Err(SlotError::Io(format!("refusing slot file name {name:?}")));
        }
        // Never follow or replace a planted link at the slot path.
        let replace_existing = match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(SlotError::Io(format!(
                    "refusing symlinked slot directory {}",
                    dir.display()
                )));
            }
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(io_err(&dir, &err)),
        };
        let staging = dir.with_file_name(format!(".staging-{}", uuid::Uuid::new_v4().simple()));
        let staged = stage_binaries(&staging, binaries);
        if staged.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        staged?;
        if replace_existing {
            fs::remove_dir_all(&dir).map_err(|err| io_err(&dir, &err))?;
        }
        fs::rename(&staging, &dir).map_err(|err| io_err(&dir, &err))?;

        let previous = match &self.state.active {
            Some(active) if active.phase == SlotPhase::Committed && active.version != version => {
                Some(active.version.clone())
            }
            // Replacing an unproven trial keeps the last committed slot as N-1.
            _ => self.state.previous.clone(),
        };
        self.state.previous = previous;
        self.state.active = Some(ActiveSlot {
            version: version.to_owned(),
            phase: SlotPhase::Trial { boots: 0 },
        });
        self.persist()?;
        self.prune()?;
        Ok(dir)
    }

    /// Count a boot *before* running the active slot; roll back when the
    /// trial already used [`MAX_TRIAL_BOOTS`] boots without committing.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError`] when state cannot be persisted.
    pub fn begin_boot(&mut self) -> Result<BootDecision, SlotError> {
        let Some(active) = self.state.active.clone() else {
            return Ok(BootDecision::Empty);
        };
        let SlotPhase::Trial { boots } = active.phase else {
            let dir = self.slot_dir(&active.version)?;
            return Ok(BootDecision::Run {
                version: active.version,
                dir,
                trial: false,
            });
        };
        if boots >= MAX_TRIAL_BOOTS {
            return self.rollback(active.version);
        }
        self.state.active = Some(ActiveSlot {
            version: active.version.clone(),
            phase: SlotPhase::Trial { boots: boots + 1 },
        });
        self.persist()?;
        let dir = self.slot_dir(&active.version)?;
        Ok(BootDecision::Run {
            version: active.version,
            dir,
            trial: true,
        })
    }

    /// Report continuous healthy runtime; commits a trial once it reaches
    /// [`TRIAL_COMMIT_AFTER`]. Returns `true` when this call committed.
    ///
    /// # Errors
    ///
    /// Returns [`SlotError`] when state cannot be persisted.
    pub fn report_healthy(&mut self, healthy_for: Duration) -> Result<bool, SlotError> {
        let Some(active) = self.state.active.as_mut() else {
            return Ok(false);
        };
        if !matches!(active.phase, SlotPhase::Trial { .. }) || healthy_for < TRIAL_COMMIT_AFTER {
            return Ok(false);
        }
        active.phase = SlotPhase::Committed;
        self.persist()?;
        self.prune()?;
        Ok(true)
    }

    fn rollback(&mut self, bad: String) -> Result<BootDecision, SlotError> {
        self.state.quarantined_versions.insert(bad.clone());
        let restored = self.state.previous.take();
        self.state.active = restored.as_ref().map(|version| ActiveSlot {
            version: version.clone(),
            phase: SlotPhase::Committed,
        });
        // Persist the decision before touching the bad slot's files.
        self.persist()?;
        let bad_dir = self.slot_dir(&bad)?;
        if bad_dir.exists() {
            fs::remove_dir_all(&bad_dir).map_err(|err| io_err(&bad_dir, &err))?;
        }
        Ok(BootDecision::RolledBack {
            quarantined: bad,
            restored,
        })
    }

    /// Remove every slot directory except the active and retained N-1 slots.
    fn prune(&self) -> Result<(), SlotError> {
        let keep: BTreeSet<PathBuf> = self
            .state
            .active
            .iter()
            .map(|active| active.version.as_str())
            .chain(self.state.previous.as_deref())
            .map(|version| self.slot_dir(version))
            .collect::<Result<_, _>>()?;
        let slots = self.root.join(SLOTS_DIR);
        let Ok(entries) = fs::read_dir(&slots) else {
            return Ok(());
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
            if is_dir && !keep.contains(&path) {
                fs::remove_dir_all(&path).map_err(|err| io_err(&path, &err))?;
            }
        }
        Ok(())
    }

    fn persist(&self) -> Result<(), SlotError> {
        fs::create_dir_all(&self.root).map_err(|err| io_err(&self.root, &err))?;
        let bytes = serde_json::to_vec_pretty(&self.state)
            .map_err(|err| SlotError::CorruptState(err.to_string()))?;
        let path = self.root.join(STATE_FILE);
        ownmesh_persist::write_atomically(&path, &bytes).map_err(|err| io_err(&path, &err))
    }
}

/// A plain file name: no separators, traversal, drive/stream colon, or control
/// characters.
fn is_safe_binary_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && !name.contains("..")
        && !name
            .chars()
            .any(|c| matches!(c, '/' | '\\' | ':') || c.is_control())
}

fn stage_binaries(staging: &Path, binaries: &BTreeMap<String, Vec<u8>>) -> Result<(), SlotError> {
    fs::create_dir_all(staging).map_err(|err| io_err(staging, &err))?;
    for (name, bytes) in binaries {
        crate::install_fs::write_binary_atomic_temp(&staging.join(name), bytes)
            .map_err(|err| SlotError::Io(err.to_string()))?;
    }
    Ok(())
}

fn io_err(path: &Path, err: &std::io::Error) -> SlotError {
    SlotError::Io(format!("{}: {err}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bins(tag: &str) -> BTreeMap<String, Vec<u8>> {
        BTreeMap::from([("ownmeshd".to_owned(), tag.as_bytes().to_vec())])
    }

    fn committed(manager: &mut SlotManager, version: &str) {
        manager.install_trial(version, &bins(version)).unwrap();
        assert!(matches!(
            manager.begin_boot().unwrap(),
            BootDecision::Run { trial: true, .. }
        ));
        assert!(manager.report_healthy(TRIAL_COMMIT_AFTER).unwrap());
    }

    #[test]
    fn trial_commits_only_after_120s_healthy_runtime() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        manager.install_trial("1.2.0", &bins("a")).unwrap();
        manager.begin_boot().unwrap();
        assert!(!manager.report_healthy(Duration::from_secs(119)).unwrap());
        assert!(manager.report_healthy(TRIAL_COMMIT_AFTER).unwrap());
        let reopened = SlotManager::open(tmp.path()).unwrap();
        assert_eq!(reopened.active().unwrap().phase, SlotPhase::Committed);
    }

    #[test]
    fn three_failed_trial_boots_roll_back_and_quarantine() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        committed(&mut manager, "1.2.0");
        manager.install_trial("1.3.0", &bins("bad")).unwrap();
        assert_eq!(manager.previous(), Some("1.2.0"));

        for boot in 1..=MAX_TRIAL_BOOTS {
            // Re-open each time: a crashed boot leaves only durable state.
            let mut manager = SlotManager::open(tmp.path()).unwrap();
            let decision = manager.begin_boot().unwrap();
            assert!(
                matches!(&decision, BootDecision::Run { version, trial: true, .. } if version == "1.3.0"),
                "boot {boot}: {decision:?}"
            );
        }
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        assert_eq!(
            manager.begin_boot().unwrap(),
            BootDecision::RolledBack {
                quarantined: "1.3.0".into(),
                restored: Some("1.2.0".into()),
            }
        );
        let manager = SlotManager::open(tmp.path()).unwrap();
        assert_eq!(manager.active().unwrap().version, "1.2.0");
        assert!(manager.is_quarantined("1.3.0"));
        assert!(!manager.slot_dir("1.3.0").unwrap().exists());
        assert!(manager
            .slot_dir("1.2.0")
            .unwrap()
            .join("ownmeshd")
            .is_file());

        let mut manager = SlotManager::open(tmp.path()).unwrap();
        assert_eq!(
            manager.install_trial("1.3.0", &bins("again")),
            Err(SlotError::Quarantined("1.3.0".into()))
        );
        assert!(matches!(
            manager.begin_boot().unwrap(),
            BootDecision::Run { trial: false, .. }
        ));
    }

    #[test]
    fn only_active_and_previous_slots_are_retained() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        for version in ["1.0.0", "1.1.0", "1.2.0"] {
            committed(&mut manager, version);
        }
        let mut names: Vec<String> = fs::read_dir(tmp.path().join(SLOTS_DIR))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["v1.1.0", "v1.2.0"]);
    }

    #[test]
    fn unsafe_binary_names_are_refused_before_staging() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "../x",
            "x..y",
            ":",
            "C:evil",
            "own\nmesh",
            "own\0d",
            "tab\t",
        ] {
            let binaries = BTreeMap::from([(bad.to_owned(), b"x".to_vec())]);
            assert!(
                matches!(
                    manager.install_trial("1.0.0", &binaries),
                    Err(SlotError::Io(_))
                ),
                "{bad:?}"
            );
        }
        assert!(manager.active().is_none());
        assert!(!tmp.path().join(SLOTS_DIR).exists(), "nothing staged");
    }

    #[cfg(unix)]
    #[test]
    fn slot_binaries_are_executable() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        let dir = manager.install_trial("1.0.0", &bins("x")).unwrap();
        let mode = fs::metadata(dir.join("ownmeshd"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "mode {mode:o}");
        assert_eq!(mode & 0o777, 0o755, "mode {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_slot_directory_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("keep"), b"victim").unwrap();
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        let slot = manager.slot_dir("1.0.0").unwrap();
        fs::create_dir_all(slot.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(outside.path(), &slot).unwrap();
        let error = manager.install_trial("1.0.0", &bins("x")).unwrap_err();
        assert!(
            matches!(error, SlotError::Io(ref m) if m.contains("symlink")),
            "{error}"
        );
        assert!(fs::symlink_metadata(&slot)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(outside.path().join("keep")).unwrap(), b"victim");
        assert!(manager.active().is_none());
        // A dangling link fails closed too.
        drop(outside);
        assert!(manager.install_trial("1.0.0", &bins("x")).is_err());
    }

    #[test]
    fn traversal_versions_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = SlotManager::open(tmp.path()).unwrap();
        for bad in ["../1.0.0", "1.0", "v1.0.0", "1.0.0/../../x"] {
            assert!(manager.install_trial(bad, &bins("x")).is_err(), "{bad}");
        }
    }
}
