//! macOS backend: the bundled `OwnMeshNotifier.app` helper.
//!
//! `UNUserNotificationCenter` requires a signed app bundle, so notifications
//! go through a helper app instead of `osascript` or a shell. The helper is
//! used only from a verified location (next to the running executable, or
//! `/Applications`) where no checked path component is a symlink, writable by
//! group or others, or owned by anyone but root or the current user. The
//! bundle is re-verified immediately before every spawn, the helper receives
//! an exact argv, and its environment is cleared down to
//! [`HELPER_ENV_ALLOWLIST`] so daemon credentials are never inherited.
//! Without a verified helper the caller degrades to no-op.
//!
//! Path verification, argv, and environment construction are
//! platform-neutral so they are tested on every CI host; only process
//! dispatch is macOS-specific.

use crate::content::NotificationContent;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Bundle directory name of the helper app.
pub const HELPER_BUNDLE: &str = "OwnMeshNotifier.app";
/// Executable inside the bundle.
const HELPER_EXECUTABLE: [&str; 3] = ["Contents", "MacOS", "OwnMeshNotifier"];
/// Non-secret session variables the helper inherits; nothing else is passed.
pub const HELPER_ENV_ALLOWLIST: [&str; 5] = ["HOME", "USER", "TMPDIR", "LANG", "LC_ALL"];

/// Helper bundle locations to try, in order: beside `exe_dir`, then `/Applications`.
#[must_use]
pub fn helper_bundles(exe_dir: &Path) -> [PathBuf; 2] {
    [
        exe_dir.join(HELPER_BUNDLE),
        Path::new("/Applications").join(HELPER_BUNDLE),
    ]
}

/// Verify `bundle` and return its helper executable path.
///
/// The bundle, `Contents`, `Contents/MacOS`, and the executable must each
/// exist without being a symlink. On Unix each must also be owned by root or
/// the effective user and not be group/world-writable, and the executable must
/// carry an execute bit. The bundle's parent is not checked (`/Applications`
/// is admin-group-writable by design).
///
/// # Errors
///
/// Returns a human reason for the first failed check.
pub fn verify_helper_bundle(bundle: &Path) -> Result<PathBuf, String> {
    let mut path = bundle.to_path_buf();
    check_component(&path, true)?;
    for (index, part) in HELPER_EXECUTABLE.iter().enumerate() {
        path.push(part);
        check_component(&path, index + 1 < HELPER_EXECUTABLE.len())?;
    }
    Ok(path)
}

fn check_component(path: &Path, directory: bool) -> Result<(), String> {
    let meta =
        std::fs::symlink_metadata(path).map_err(|err| format!("{}: {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{} is a symlink", path.display()));
    }
    let type_ok = if directory {
        meta.is_dir()
    } else {
        meta.is_file()
    };
    if !type_ok {
        return Err(format!("{} has an unexpected file type", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = rustix::process::geteuid().as_raw();
        owner_and_mode_ok(meta.mode(), meta.uid(), euid, !directory)
            .map_err(|why| format!("{} {why}", path.display()))?;
    }
    Ok(())
}

/// Ownership and permission rule for one helper path component.
#[cfg(unix)]
fn owner_and_mode_ok(mode: u32, uid: u32, euid: u32, executable: bool) -> Result<(), &'static str> {
    if uid != 0 && uid != euid {
        return Err("is not owned by root or the current user");
    }
    if mode & 0o022 != 0 {
        return Err("is group- or world-writable");
    }
    if executable && mode & 0o111 == 0 {
        return Err("is not executable");
    }
    Ok(())
}

/// The helper's whole environment: [`HELPER_ENV_ALLOWLIST`] entries that
/// `lookup` resolves, in allowlist order.
#[must_use]
pub fn helper_env(
    lookup: impl Fn(&'static str) -> Option<OsString>,
) -> Vec<(&'static str, OsString)> {
    HELPER_ENV_ALLOWLIST
        .iter()
        .filter_map(|name| lookup(name).map(|value| (*name, value)))
        .collect()
}

/// Exact helper argv to show `content`.
#[must_use]
pub fn show_argv(content: &NotificationContent) -> Vec<String> {
    let mut argv = vec![
        "--id".to_owned(),
        content.tag.clone(),
        "--title".to_owned(),
        content.title.clone(),
        "--body".to_owned(),
        content.body.clone(),
    ];
    if let Some(url) = &content.click_url {
        argv.push("--open-url".to_owned());
        argv.push(url.clone());
    }
    argv
}

/// Exact helper argv to remove a delivered notification.
#[must_use]
pub fn dismiss_argv(id: &str) -> Vec<String> {
    vec!["--remove".to_owned(), id.to_owned()]
}

#[cfg(target_os = "macos")]
pub use dispatch::MacOsHelperBackend;

#[cfg(target_os = "macos")]
mod dispatch {
    use super::{dismiss_argv, helper_bundles, helper_env, show_argv, verify_helper_bundle};
    use crate::backend::{
        DesktopNotifier, NotificationHandle, NotifyError, NotifyFuture, NotifyStatus,
    };
    use crate::content::NotificationContent;
    use std::path::PathBuf;
    use std::process::Stdio;
    use std::time::Duration;

    const HELPER_TIMEOUT: Duration = Duration::from_secs(10);

    /// Notifications through a verified `OwnMeshNotifier.app`.
    #[derive(Debug)]
    pub struct MacOsHelperBackend {
        /// Verified at discovery and again before every spawn.
        bundle: PathBuf,
    }

    impl MacOsHelperBackend {
        /// Locate a verified helper bundle.
        ///
        /// # Errors
        ///
        /// Returns the reason when no candidate verifies.
        pub fn discover() -> Result<Self, String> {
            let exe = std::env::current_exe().map_err(|err| err.to_string())?;
            let dir = exe
                .parent()
                .ok_or_else(|| "executable has no parent directory".to_owned())?;
            let mut reasons = Vec::new();
            for bundle in helper_bundles(dir) {
                match verify_helper_bundle(&bundle) {
                    Ok(_) => return Ok(Self { bundle }),
                    Err(reason) => reasons.push(reason),
                }
            }
            Err(format!(
                "OwnMeshNotifier.app helper not available ({})",
                reasons.join("; ")
            ))
        }

        async fn run(&self, argv: Vec<String>) -> Result<(), NotifyError> {
            // Re-verify right before spawning: the bundle may have been
            // swapped or loosened since discovery.
            let helper = verify_helper_bundle(&self.bundle).map_err(NotifyError::Backend)?;
            let mut child = tokio::process::Command::new(&helper)
                .args(argv)
                .env_clear()
                .envs(helper_env(std::env::var_os))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|err| NotifyError::Backend(err.to_string()))?;
            let status = tokio::time::timeout(HELPER_TIMEOUT, child.wait())
                .await
                .map_err(|_| NotifyError::Backend("helper timed out".into()))?
                .map_err(|err| NotifyError::Backend(err.to_string()))?;
            if status.success() {
                Ok(())
            } else {
                Err(NotifyError::Backend(format!("helper exited with {status}")))
            }
        }
    }

    impl DesktopNotifier for MacOsHelperBackend {
        fn status(&self) -> NotifyStatus {
            NotifyStatus::Available {
                backend: "macos-helper",
            }
        }

        fn show<'a>(
            &'a self,
            content: &'a NotificationContent,
        ) -> NotifyFuture<'a, NotificationHandle> {
            Box::pin(async move {
                self.run(show_argv(content)).await?;
                Ok(NotificationHandle::new(content.tag.clone()))
            })
        }

        fn dismiss<'a>(&'a self, handle: &'a NotificationHandle) -> NotifyFuture<'a, ()> {
            Box::pin(async move { self.run(dismiss_argv(handle.as_str())).await })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn content(url: Option<&str>) -> NotificationContent {
        NotificationContent {
            tag: "op_1".into(),
            title: "T".into(),
            body: "B; rm -rf / $(x)".into(),
            click_url: url.map(str::to_owned),
        }
    }

    #[test]
    fn argv_is_exact_and_never_shell_joined() {
        assert_eq!(
            show_argv(&content(Some("https://cp.test/approve?operation_id=op_1"))),
            [
                "--id",
                "op_1",
                "--title",
                "T",
                "--body",
                "B; rm -rf / $(x)",
                "--open-url",
                "https://cp.test/approve?operation_id=op_1"
            ]
        );
        assert_eq!(show_argv(&content(None)).len(), 6);
        assert_eq!(dismiss_argv("op_1"), ["--remove", "op_1"]);
    }

    #[test]
    fn candidates_are_beside_the_executable_then_applications() {
        let [beside, system] = helper_bundles(Path::new("/opt/ownmesh/bin"));
        assert_eq!(beside, Path::new("/opt/ownmesh/bin/OwnMeshNotifier.app"));
        assert_eq!(system, Path::new("/Applications/OwnMeshNotifier.app"));
    }

    #[test]
    fn missing_bundle_is_rejected() {
        let dir = std::env::temp_dir().join("ownmesh-notify-missing-helper");
        assert!(verify_helper_bundle(&dir.join(HELPER_BUNDLE)).is_err());
    }

    /// A fresh helper bundle with explicit `0o755` modes (umask-independent).
    #[cfg(unix)]
    fn fake_bundle(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "ownmesh-notify-helper-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join(HELPER_BUNDLE);
        let macos = bundle.join("Contents").join("MacOS");
        std::fs::create_dir_all(&macos).unwrap();
        let exe = macos.join("OwnMeshNotifier");
        std::fs::write(&exe, b"#!/bin/true\n").unwrap();
        for path in [&bundle, &bundle.join("Contents"), &macos, &exe] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        (root, bundle, exe)
    }

    #[cfg(unix)]
    #[test]
    fn verified_bundle_accepts_real_files_and_rejects_symlinks() {
        let (root, bundle, exe) = fake_bundle("symlink");
        assert_eq!(verify_helper_bundle(&bundle).unwrap(), exe);

        let link = root.join("linked").join(HELPER_BUNDLE);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&bundle, &link).unwrap();
        assert!(verify_helper_bundle(&link).is_err(), "symlinked bundle");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn writable_or_non_executable_components_are_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let (root, bundle, exe) = fake_bundle("modes");
        let contents = bundle.join("Contents");
        let macos = contents.join("MacOS");
        for path in [&bundle, &contents, &macos, &exe] {
            for loose in [0o775, 0o757, 0o777] {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(loose)).unwrap();
                let err = verify_helper_bundle(&bundle).unwrap_err();
                assert!(
                    err.contains("writable"),
                    "{} {loose:o}: {err}",
                    path.display()
                );
            }
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = verify_helper_bundle(&bundle).unwrap_err();
        assert!(err.contains("not executable"), "{err}");
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(verify_helper_bundle(&bundle).unwrap(), exe);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn components_must_be_owned_by_root_or_the_effective_user() {
        assert!(owner_and_mode_ok(0o755, 0, 501, true).is_ok());
        assert!(owner_and_mode_ok(0o755, 501, 501, true).is_ok());
        assert!(owner_and_mode_ok(0o755, 502, 501, false).is_err());
        assert!(owner_and_mode_ok(0o644, 501, 501, false).is_ok());
        assert!(owner_and_mode_ok(0o644, 501, 501, true).is_err());
        assert!(owner_and_mode_ok(0o1777, 0, 501, false).is_err());
    }

    #[test]
    fn helper_env_forwards_only_the_session_allowlist() {
        let fake = |name: &str| -> Option<OsString> {
            match name {
                "HOME" => Some("/Users/a".into()),
                "LANG" => Some("en_US.UTF-8".into()),
                "OWNMESH_KEYSTORE_PASSWORD" | "OWNMESH_CLIENT_CREDENTIAL" | "PATH" => {
                    Some("secret".into())
                }
                _ => None,
            }
        };
        assert_eq!(
            helper_env(fake),
            [("HOME", "/Users/a".into()), ("LANG", "en_US.UTF-8".into())]
        );
        assert!(HELPER_ENV_ALLOWLIST
            .iter()
            .all(|name| !name.starts_with("OWNMESH_")));
    }
}
