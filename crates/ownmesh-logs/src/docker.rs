//! Docker / Podman container log provider.
//!
//! Runs `docker logs` (or `podman logs` fallback) without a shell, under the
//! shared deadline and output cap. Compiles on all targets; queries fail with
//! `Unavailable` when no runtime is present. Cursor is a line offset into the
//! fetched tail.
//!
//! The container name must match Docker's name/id grammar
//! (`[A-Za-z0-9][A-Za-z0-9_.-]*`) and is passed after `--`, so it can never be
//! parsed as an option.

use crate::command::{run_bounded, Limits, RunError};
use crate::{
    check_cursor, page_from_lines, page_limit, LogCursor, LogError, LogPage, LogProvider, LogResult,
};
use std::process::Command;

/// Longest accepted container name or id.
const MAX_CONTAINER_LEN: usize = 255;

/// Default provider id.
#[allow(dead_code)]
pub const DEFAULT_ID: &str = "docker";

/// Docker/Podman logs provider.
#[derive(Debug, Clone)]
pub struct DockerLogProvider {
    id: String,
    /// Container name or id. When `None`, query returns Unavailable.
    container: Option<String>,
    /// Override binary for tests (`docker`, `podman`, or a mock script).
    binary: Option<String>,
    fetch_cap: usize,
}

impl DockerLogProvider {
    #[must_use]
    pub fn new(id: impl Into<String>, container: Option<String>) -> Self {
        Self {
            id: id.into(),
            container,
            binary: None,
            fetch_cap: 200,
        }
    }

    #[must_use]
    pub fn with_binary(mut self, binary: impl Into<String>) -> Self {
        self.binary = Some(binary.into());
        self
    }

    #[must_use]
    pub fn container(&self) -> Option<&str> {
        self.container.as_deref()
    }
}

impl LogProvider for DockerLogProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn query(&self, cursor: Option<&LogCursor>, limit: usize) -> LogResult<LogPage> {
        let start = check_cursor(&self.id, cursor)?;
        let limit = page_limit(limit)?;
        let Some(container) = self.container.as_deref() else {
            return Err(LogError::Unavailable(
                "docker provider has no container configured".into(),
            ));
        };
        validate_container(container)?;
        let need = usize::try_from(start)
            .unwrap_or(usize::MAX)
            .saturating_add(limit);
        let fetch_n = need.min(self.fetch_cap);
        let lines = fetch_container_logs(self.binary.as_deref(), container, fetch_n)?;
        Ok(page_from_lines(&self.id, &lines, start, limit))
    }
}

/// Reject anything outside Docker's container name/id grammar. No filtering:
/// a name that needs cleaning is an error, never a different container.
fn validate_container(name: &str) -> LogResult<()> {
    let mut chars = name.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if first_ok && rest_ok && name.len() <= MAX_CONTAINER_LEN {
        Ok(())
    } else {
        Err(LogError::InvalidArgument(format!(
            "invalid container name {name:?}: expected [A-Za-z0-9][A-Za-z0-9_.-]*"
        )))
    }
}

fn docker_args(container: &str, count: usize) -> Vec<String> {
    vec![
        "logs".into(),
        "--tail".into(),
        count.max(1).to_string(),
        "--".into(),
        container.into(),
    ]
}

fn fetch_container_logs(
    binary: Option<&str>,
    container: &str,
    count: usize,
) -> LogResult<Vec<String>> {
    let candidates: Vec<&str> = match binary {
        Some(b) => vec![b],
        None => vec!["docker", "podman"],
    };
    let mut last_err = LogError::Unavailable("no container runtime found".into());
    for bin in candidates {
        match run_logs(bin, container, count) {
            Ok(lines) => return Ok(lines),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn run_logs(bin: &str, container: &str, count: usize) -> LogResult<Vec<String>> {
    let mut cmd = Command::new(bin);
    cmd.args(docker_args(container, count));
    let output = run_bounded(cmd, Limits::DEFAULT).map_err(|e| match e {
        RunError::NotFound => LogError::Unavailable(format!("{bin} not found")),
        RunError::Failed(msg) => LogError::Backend(msg),
    })?;
    if !output.status.success() {
        return Err(LogError::Backend(
            output.failure_message(&format!("{bin} logs")),
        ));
    }
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    if text.is_empty() {
        text = String::from_utf8_lossy(&output.stderr).into_owned();
    }
    Ok(text
        .lines()
        .map(str::to_owned)
        .filter(|l| !l.is_empty())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use std::fs;
    #[cfg(windows)]
    use std::io::Write;
    #[cfg(windows)]
    use tempfile::tempdir;

    #[test]
    fn missing_container_is_unavailable() {
        let p = DockerLogProvider::new("docker", None);
        let err = p.query(None, 5).unwrap_err();
        assert!(matches!(err, LogError::Unavailable(_)), "{err}");
    }

    #[test]
    fn mock_binary_cursor_pages() {
        #[cfg(windows)]
        let dir = tempdir().unwrap();
        #[cfg(windows)]
        let bin = {
            let path = dir.path().join("mock-docker.cmd");
            // %* ignored; always print three lines.
            let mut f = fs::File::create(&path).unwrap();
            writeln!(f, "@echo line-a").unwrap();
            writeln!(f, "@echo line-b").unwrap();
            writeln!(f, "@echo line-c").unwrap();
            path.to_string_lossy().into_owned()
        };
        #[cfg(not(windows))]
        let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mock-docker");

        let p = DockerLogProvider::new("docker", Some("ctr".into())).with_binary(bin);
        let page1 = p.query(None, 2).unwrap();
        assert_eq!(page1.lines.len(), 2);
        assert_eq!(page1.lines[0].text, "line-a");
        assert!(!page1.exhausted);
        let page2 = p.query(page1.next_cursor.as_ref(), 5).unwrap();
        assert_eq!(page2.lines.len(), 1);
        assert_eq!(page2.lines[0].text, "line-c");
        assert!(page2.exhausted);
    }

    #[test]
    fn option_like_or_malformed_names_are_rejected_before_spawn() {
        for name in [
            "",
            "-v",
            "--privileged",
            "a b",
            "../etc",
            "ctr;rm",
            "ctr/../x",
            "ns:ctr",
            &"a".repeat(MAX_CONTAINER_LEN + 1),
        ] {
            let p = DockerLogProvider::new("docker", Some(name.to_string()))
                .with_binary("/nonexistent/must-not-run");
            let err = p.query(None, 1).unwrap_err();
            assert!(
                matches!(err, LogError::InvalidArgument(_)),
                "{name:?}: {err}"
            );
        }
        for name in ["web", "my_app.1-2", "4f2a9c0d1e3b"] {
            validate_container(name).unwrap();
        }
    }

    #[test]
    fn zero_limit_is_rejected() {
        let p = DockerLogProvider::new("docker", Some("ctr".into()));
        assert!(matches!(
            p.query(None, 0).unwrap_err(),
            LogError::InvalidArgument(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn container_is_passed_after_end_of_options() {
        let bin = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/mock-echo-args");
        let p = DockerLogProvider::new("docker", Some("web-1".into())).with_binary(bin);
        let page = p.query(None, 10).unwrap();
        let argv: Vec<&str> = page.lines.iter().map(|l| l.text.as_str()).collect();
        assert_eq!(argv, ["logs", "--tail", "10", "--", "web-1"]);
    }

    #[test]
    fn missing_runtime_is_unavailable() {
        let p = DockerLogProvider::new("docker", Some("ctr".into()))
            .with_binary("/nonexistent/ownmesh-docker");
        let err = p.query(None, 1).unwrap_err();
        assert!(matches!(err, LogError::Unavailable(_)), "{err}");
    }
}
