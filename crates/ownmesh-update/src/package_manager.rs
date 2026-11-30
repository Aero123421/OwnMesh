//! Detect installs owned by an OS package manager (self-update must defer).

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

    /// Command the operator should run instead of self-update.
    #[must_use]
    pub const fn upgrade_command(self) -> &'static str {
        match self {
            Self::Homebrew => "brew upgrade ownmesh",
            Self::WinGet => "winget upgrade OwnMesh.OwnMesh",
            Self::Scoop => "scoop update ownmesh",
            Self::Nix => "nix profile upgrade ownmesh (or update your flake input)",
        }
    }
}

impl fmt::Display for PackageManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Return the package manager that owns `install_dir`, if any.
///
/// `OWNMESH_HOMEBREW` (set by the formula wrapper) forces Homebrew.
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
    fn upgrade_hint_names_the_manager_command() {
        assert!(PackageManager::Scoop.upgrade_command().starts_with("scoop"));
        assert!(PackageManager::WinGet
            .upgrade_command()
            .starts_with("winget"));
        assert_eq!(PackageManager::Nix.to_string(), "nix");
    }
}
