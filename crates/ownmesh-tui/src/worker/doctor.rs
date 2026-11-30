//! Diagnostics come from the real `ownmesh doctor --offline --json`, not
//! from guessed observations, so a check is never a false PASS.

use super::parse;
use crate::model::{CheckRow, DoctorVerdict};
use crate::state::{Fault, FaultKind};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const DOCTOR_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_STDOUT: u64 = 512 * 1024;

/// The `ownmesh` CLI installed beside this binary, if any.
#[must_use]
pub fn sibling_cli(current_exe: &Path) -> PathBuf {
    current_exe.with_file_name(format!("ownmesh{}", std::env::consts::EXE_SUFFIX))
}

/// Run the doctor read-only and without network.
///
/// # Errors
///
/// `CliMissing` when the CLI is absent; `Other` for spawn, timeout, or a
/// reply that is not a doctor report (a failing report is still a report).
pub async fn run(cli: Option<&Path>) -> Result<(Vec<CheckRow>, DoctorVerdict), Fault> {
    let Some(cli) = cli.filter(|path| path.is_file()) else {
        return Err(Fault::bare(FaultKind::CliMissing));
    };
    let mut child = tokio::process::Command::new(cli)
        .args(["doctor", "--offline", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| Fault::new(FaultKind::Other, &format!("ownmesh doctor: {err}")))?;
    let Some(stdout) = child.stdout.take() else {
        return Err(Fault::new(FaultKind::Other, "ownmesh doctor: no output"));
    };
    let mut output = Vec::new();
    let mut limited = stdout.take(MAX_STDOUT);
    let read = limited.read_to_end(&mut output);
    match tokio::time::timeout(DOCTOR_TIMEOUT, read).await {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            return Err(Fault::new(
                FaultKind::Other,
                &format!("ownmesh doctor: {err}"),
            ))
        }
        Err(_) => return Err(Fault::new(FaultKind::Other, "ownmesh doctor timed out")),
    }
    // Exit status 2 still carries a report of failing checks.
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    parse::doctor(&output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn missing_cli_is_reported_not_faked() {
        let fault = run(None).await.unwrap_err();
        assert_eq!(fault.kind, FaultKind::CliMissing);
        let dir = tempfile::tempdir().unwrap();
        let fault = run(Some(&dir.path().join("ownmesh"))).await.unwrap_err();
        assert_eq!(fault.kind, FaultKind::CliMissing);
    }

    #[test]
    fn sibling_path_sits_beside_the_tui() {
        let path = sibling_cli(Path::new("/opt/ownmesh/bin/ownmesh-tui"));
        assert_eq!(path.parent(), Some(Path::new("/opt/ownmesh/bin")));
        assert!(path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("ownmesh"));
    }
}
