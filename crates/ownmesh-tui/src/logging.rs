//! Tracing setup. One-shot modes log to stderr; the interactive UI logs only
//! to `$OWNMESH_RUNTIME_DIR/tui.log`, because any stderr write while the
//! alternate screen is up would corrupt the terminal.

use std::fs::{File, OpenOptions};
use std::path::Path;
use std::sync::Mutex;
use tracing_subscriber::EnvFilter;

fn filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"))
}

/// Log to stderr (`--status`, `--check-i18n`).
pub fn init_stderr() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter())
        .with_writer(std::io::stderr)
        .try_init();
}

fn open_log(runtime_dir: &Path) -> Option<File> {
    let path = runtime_dir.join("tui.log");
    // Never follow a planted symlink into another file.
    if std::fs::symlink_metadata(&path).is_ok_and(|meta| !meta.file_type().is_file()) {
        return None;
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).ok()
}

/// Log to `runtime_dir/tui.log`; without a usable file, log nowhere.
pub fn init_file(runtime_dir: &Path) {
    if let Some(file) = open_log(runtime_dir) {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter())
            .with_ansi(false)
            .with_writer(Mutex::new(file))
            .try_init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_file_is_created_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        assert!(open_log(dir.path()).is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("tui.log"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o077,
                0,
                "tui.log must not be group/other accessible"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_log_path_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join("tui.log")).unwrap();
        assert!(open_log(dir.path()).is_none());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }
}
