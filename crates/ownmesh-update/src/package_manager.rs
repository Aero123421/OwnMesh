//! Detect installs owned by an OS package manager (self-update must defer).
//!
//! OwnMesh publishes no Homebrew, WinGet, or Scoop package; only signed
//! release archives and the install scripts ship. Detection still refuses to
//! rewrite an install that any package manager owns, but the guidance stays
//! generic instead of naming commands for packages that do not exist.

use std::env;
use std::fmt;
use std::path::Path;

/// Package managers whose installs must never be rewritten by self-update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    /// Homebrew / Linuxbrew (`Cellar`, `/opt/homebrew`, `/home/linuxbrew`).
    Homebrew,
    /// Windows Package Manager portable installs.
    WinGet,
    /// Scoop (`scoop\apps\ownmesh`).
    Scoop,
    /// Nix / NixOS (`/nix/store/` is immutable).
    Nix,
}

impl PackageManager {
    /// Stable display / JSON name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Homebrew => "homebrew",
            Self::WinGet => "winget",
            Self::Scoop => "scoop",
            Self::Nix => "nix",
        }
    }
}

/// What the operator should do instead of self-update on a managed install.
pub const MANAGED_INSTALL_GUIDANCE: &str =
    "update via the package manager that installed ownmesh, \
or download a signed release archive from GitHub Releases";

impl fmt::Display for PackageManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Return the package manager that owns `install_dir`, if any.
///
/// `OWNMESH_HOMEBREW` forces Homebrew for installs whose path is not
/// recognizable (for example a formula linked into `/usr/local/bin`). It is an
/// opt-in override for packagers; no shipped formula or wrapper sets it.
#[must_use]
pub fn detect_package_manager(install_dir: &Path) -> Option<PackageManager> {
    if env::var_os("OWNMESH_HOMEBREW").is_some() {
        return Some(PackageManager::Homebrew);
    }
    classify_install_path(&install_dir.to_string_lossy())
}

fn classify_install_path(raw: &str) -> Option<PackageManager> {
    let lower = raw.replace('\\', "/").to_ascii_lowercase();
    if lower.starts_with("/nix/store/") || lower.contains("/nix/store/") {
        return Some(PackageManager::Nix);
    }
    if lower.contains("/cellar/ownmesh")
        || (lower.contains("/ownmesh") && lower.contains("homebrew"))
        || lower.contains("/opt/homebrew/")
        || lower.contains("/home/linuxbrew/.linuxbrew")
    {
        return Some(PackageManager::Homebrew);
    }
    if lower.contains("/scoop/apps/") || lower.contains("/scoop/shims") {
        return Some(PackageManager::Scoop);
    }
    if lower.contains("/microsoft/winget/packages/") || lower.contains("/microsoft/winget/links") {
        return Some(PackageManager::WinGet);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{classify_install_path, PackageManager};
    use crate::UpdateError;

    #[test]
    fn classifies_every_supported_manager() {
        let cases = [
            (
                "/usr/local/Cellar/ownmesh/1.2.0/bin",
                Some(PackageManager::Homebrew),
            ),
            ("/opt/homebrew/bin", Some(PackageManager::Homebrew)),
            (
                "/home/linuxbrew/.linuxbrew/bin",
                Some(PackageManager::Homebrew),
            ),
            (
                "/nix/store/abc123-ownmesh-1.2.0/bin",
                Some(PackageManager::Nix),
            ),
            (
                r"C:\Users\a\scoop\apps\ownmesh\current",
                Some(PackageManager::Scoop),
            ),
            (
                r"C:\Users\a\AppData\Local\Microsoft\WinGet\Packages\OwnMesh_x\bin",
                Some(PackageManager::WinGet),
            ),
            ("/home/a/.local/bin", None),
            (r"C:\Users\a\AppData\Local\Programs\OwnMesh", None),
        ];
        for (path, expected) in cases {
            assert_eq!(classify_install_path(path), expected, "{path}");
        }
    }

    #[test]
    fn managed_install_error_gives_generic_guidance_only() {
        for manager in [
            PackageManager::Homebrew,
            PackageManager::WinGet,
            PackageManager::Scoop,
            PackageManager::Nix,
        ] {
            let message = UpdateError::PackageManaged(manager).to_string();
            assert!(message.starts_with(&format!("{manager}-managed install")));
            assert!(message.contains("signed release archive from GitHub Releases"));
            for fabricated in [
                "brew upgrade",
                "winget upgrade",
                "scoop update",
                "OwnMesh.OwnMesh",
            ] {
                assert!(!message.contains(fabricated), "{message}");
            }
        }
    }
}
