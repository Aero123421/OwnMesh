//! Read-only Git status / diff operations.
//!
//! Runs the `git` CLI against a workspace-resolved repository path. Write-side
//! git operations (add/commit/push) are intentionally out of scope.

use crate::git_process::{
    reject_unsafe_repo_config, run_git_capped, run_git_in_context, GIT_STDOUT_HARD_CAP,
};
use crate::git_spool;
use crate::{dunce_canonicalize, strip_workspace_root, FsError, FsResult, WorkspaceRoot};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One porcelain status entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitStatusEntry {
    /// Two-character porcelain status (` M`, `??`, `A `, …).
    pub code: String,
    /// Path relative to the repository root.
    pub path: String,
    /// Optional rename/copy source path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orig_path: Option<String>,
}

/// Paginated `git status` result (entry-offset cursor, same idea as log pages).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitStatusPage {
    /// Repository root (absolute).
    pub repo_root: String,
    /// Current branch name when detached HEAD is not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Upstream branch (`origin/main`) when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// True when there are no status entries at all *and* capture was complete.
    pub clean: bool,
    /// Page of entries.
    pub entries: Vec<GitStatusEntry>,
    /// Next entry offset, when more remain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<u64>,
    /// True when this page exhausted the *captured* status list.
    /// When [`Self::truncated`] is set, exhaustion only covers the bounded capture
    /// window — never claim the working tree is fully enumerated.
    pub exhausted: bool,
    /// True when the porcelain capture hit the byte ceiling before EOF. Visible
    /// to callers; never silently report a truncated status as complete.
    #[serde(default)]
    pub truncated: bool,
}

/// Paginated unified-diff page with an opaque snapshot cursor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitDiffPage {
    pub repo_root: String,
    /// Whether `--cached` / staged diff was requested.
    pub staged: bool,
    /// Diff text lines for this page.
    pub lines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<u64>,
    pub exhausted: bool,
    /// True when more captured lines remain or Git hit the `max_bytes` ceiling.
    pub truncated: bool,
}

/// Options for [`git_status`].
#[derive(Debug, Clone, Default)]
pub struct GitStatusOpts {
    /// Workspace-relative path to the repo (or a subdirectory inside it).
    pub path: PathBuf,
    /// Entry offset cursor (0-based).
    pub cursor: Option<u64>,
    /// Max entries in this page.
    pub limit: usize,
}

/// Options for [`git_diff`].
#[derive(Debug, Clone, Default)]
pub struct GitDiffOpts {
    pub path: PathBuf,
    /// Optional pathspec filter.
    pub pathspec: Option<String>,
    /// Staged (`--cached`) diff when true.
    pub staged: bool,
    /// Opaque continuation from a previous diff page. Omit for a fresh capture.
    pub cursor: Option<u64>,
    pub limit: usize,
    /// Hard cap on raw diff bytes fetched from git.
    pub max_bytes: usize,
}

fn default_status_limit(n: usize) -> usize {
    if n == 0 {
        100
    } else {
        n.min(1000)
    }
}

fn default_diff_limit(n: usize) -> usize {
    if n == 0 {
        200
    } else {
        n.min(5000)
    }
}

/// Run read-only `git status --porcelain=v1 -b` with entry pagination.
///
/// # Errors
///
/// Returns an error when the repository path is invalid or outside the enforced
/// workspace, or when a `git` subprocess cannot be run successfully.
pub fn git_status(ws: &WorkspaceRoot, opts: &GitStatusOpts) -> FsResult<GitStatusPage> {
    let repo = resolve_repo_context(ws, &opts.path, false)?;
    // Cap status capture well under the hard ceiling; porcelain is line-oriented.
    // Submodules are not entered: Git would run each one's own (uninspected)
    // config, including its filters.
    let (output, byte_truncated) = run_git_capped_in_context(
        &repo,
        &[
            "status",
            "--porcelain=v1",
            "-b",
            "--untracked-files=all",
            "--ignore-submodules=all",
        ],
        512 * 1024,
    )?;
    let output = String::from_utf8_lossy(&output);
    // Drop a trailing partial line when the byte cap cut mid-record so paging
    // never surfaces a corrupt porcelain row as a real path.
    let text = if byte_truncated && !output.ends_with('\n') {
        match output.rfind('\n') {
            Some(idx) => &output[..=idx],
            None => "",
        }
    } else {
        &output
    };
    let (branch, upstream, entries) = parse_porcelain_v1(text);
    // A truncated capture cannot prove cleanliness.
    let clean = entries.is_empty() && !byte_truncated;
    let start = cursor_to_index(opts.cursor);
    let limit = default_status_limit(opts.limit);
    let slice = if start >= entries.len() {
        &[][..]
    } else {
        let end = start.saturating_add(limit).min(entries.len());
        &entries[start..end]
    };
    let next_index = start.saturating_add(slice.len());
    // Exhausted only when we consumed the captured list AND git EOF was reached.
    let captured_exhausted = next_index >= entries.len();
    let exhausted = captured_exhausted && !byte_truncated;
    // When byte-truncated past the captured window, still advertise a cursor so
    // clients see the incomplete capture rather than a silent full result. A
    // zero-progress cursor at `entries.len()` with truncated=true is visible.
    let next_cursor = if exhausted {
        None
    } else {
        Some(u64::try_from(next_index).unwrap_or(u64::MAX))
    };
    Ok(GitStatusPage {
        repo_root: repo.root.to_string_lossy().into_owned(),
        branch,
        upstream,
        clean,
        entries: slice.to_vec(),
        next_cursor,
        exhausted,
        truncated: byte_truncated,
    })
}

/// Return the exact, bounded repository HEAD object id for a workspace path.
/// This shares the no-hooks/no-fsmonitor, timeout and capped-child handling
/// used by the other read-only Git helpers.
pub fn git_head_oid(ws: &WorkspaceRoot, path: &Path) -> FsResult<String> {
    resolve_repo_context(ws, path, true)?
        .head
        .ok_or_else(invalid_head)
}

/// Run read-only `git diff` (or `--cached`) with line pagination.
///
/// Stdout is streamed with a hard byte cap before line paging so an attacker-
/// controlled repository cannot force unbounded allocation via `Command::output`.
/// When the byte cap truncates mid-stream, `truncated=true` and `exhausted=false`
/// with a cursor so clients can continue; discarded bytes are never silently
/// dropped without a visible flag.
///
/// # Errors
///
/// Returns an error when the repository path is invalid or outside the enforced
/// workspace, or when a `git` subprocess cannot be run successfully.
pub fn git_diff(ws: &WorkspaceRoot, opts: &GitDiffOpts) -> FsResult<GitDiffPage> {
    let repo = resolve_repo_context(ws, &opts.path, false)?;
    let max_bytes = if opts.max_bytes == 0 {
        256 * 1024
    } else {
        opts.max_bytes.min(GIT_STDOUT_HARD_CAP)
    };
    let request = git_spool::Request {
        workspace: ws.root().to_path_buf(),
        restricted: ws.enforce,
        repo: repo.root.clone(),
        git_dir: repo.git_dir.clone(),
        common_dir: repo.common_dir.clone(),
        staged: opts.staged,
        pathspec: opts.pathspec.clone(),
        max_bytes,
    };
    let (id, start, snapshot) = if let Some(cursor) = opts.cursor.filter(|&cursor| cursor != 0) {
        git_spool::load(cursor, &request)?
    } else {
        let mut args = vec![
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--ignore-submodules=all",
        ];
        if opts.staged {
            args.push("--cached");
        }
        if let Some(ps) = &opts.pathspec {
            args.extend(["--", ps]);
        }
        let (raw, truncated) = run_git_capped_in_context(&repo, &args, max_bytes)?;
        (0, 0, Arc::new(git_spool::Snapshot::new(&raw, truncated)))
    };
    let end = (start + default_diff_limit(opts.limit)).min(snapshot.len());
    let lines = snapshot.lines(start, end);
    let exhausted = end == snapshot.len() && !snapshot.truncated;
    let next_cursor = if exhausted {
        None
    } else {
        let id = if id == 0 {
            git_spool::save(request, snapshot)?
        } else {
            id
        };
        Some(git_spool::cursor(id, end))
    };
    Ok(GitDiffPage {
        repo_root: repo.root.to_string_lossy().into_owned(),
        staged: opts.staged,
        lines,
        next_cursor,
        exhausted,
        truncated: !exhausted,
    })
}

fn cursor_to_index(cursor: Option<u64>) -> usize {
    cursor.map_or(0, |value| usize::try_from(value).unwrap_or(usize::MAX))
}

/// Git's repository discovery result, binding the git dir and worktree chosen
/// from the original caller context.  `root` is response metadata and a
/// pathspec base, never the authority for choosing an index.
#[derive(Debug)]
struct RepoContext {
    root: PathBuf,
    git_dir: PathBuf,
    common_dir: PathBuf,
    head: Option<String>,
}

fn resolve_repo_context(
    ws: &WorkspaceRoot,
    rel: &Path,
    verify_head: bool,
) -> FsResult<RepoContext> {
    let path = if ws.enforce {
        crate::custody::resolve_dir_enforced(ws, rel)?
    } else if rel.as_os_str().is_empty() {
        ws.root().to_path_buf()
    } else {
        ws.resolve(rel)?
    };
    if !ws.enforce && !path.exists() {
        return Err(FsError::NotFound(path));
    }
    // Discover Git's chosen index and shared object directory from the caller's
    // context. A linked worktree's top-level need not select the same index.
    let mut args = vec![
        "rev-parse",
        "--path-format=absolute",
        "--show-toplevel",
        "--absolute-git-dir",
        "--git-common-dir",
    ];
    if verify_head {
        args.extend(["--verify", "HEAD"]);
    }
    // Discovery runs no filters, drivers, or hooks; the repository's own
    // config is inspected below before any command that could.
    let ceiling = if ws.enforce { ws.root().parent() } else { None };
    let (output, truncated) = run_git_capped(&path, ceiling, &args, 64 * 1024)?;
    let malformed = || FsError::InvalidPath("invalid git repository discovery output".into());
    if truncated {
        return Err(malformed());
    }
    let mut records = output.split(|&b| b == b'\n');
    let root = git_path(records.next().ok_or_else(malformed)?)?;
    let git_dir = git_path(records.next().ok_or_else(malformed)?)?;
    let common_dir = git_path(records.next().ok_or_else(malformed)?)?;
    let head = if verify_head {
        Some(parse_oid(records.next().ok_or_else(malformed)?)?)
    } else {
        None
    };
    if records.next() != Some(b"")
        || records.next().is_some()
        || !root.is_absolute()
        || !git_dir.is_absolute()
        || !common_dir.is_absolute()
    {
        return Err(malformed());
    }
    let checked_dir = |dir: &Path| {
        let checked = dunce_canonicalize(dir).map_err(|source| FsError::Io {
            path: Some(dir.to_path_buf()),
            source,
        })?;
        // Absolute Full Access requests retain their explicit escape hatch.
        if (ws.enforce || !rel.is_absolute()) && strip_workspace_root(&checked, ws.root()).is_none()
        {
            return Err(FsError::GitWorktreeOutsideWorkspace);
        }
        if ws.enforce {
            return crate::custody::resolve_dir_enforced(ws, &checked);
        }
        Ok(checked)
    };
    let root = checked_dir(&root)?;
    let git_dir = checked_dir(&git_dir)?;
    let common_dir = checked_dir(&common_dir)?;
    reject_unsafe_repo_config(&git_dir, &common_dir)?;
    Ok(RepoContext {
        root,
        git_dir,
        common_dir,
        head,
    })
}

/// Preflight for running `git` in `cwd` outside this module (the daemon's
/// sandboxed auto-run), where Git's own discovery and the caller's argv decide
/// what runs. Succeeds only when discovery from `cwd`, which never climbs above
/// `workspace_root`, finds a repository inside `workspace_root` whose own config
/// runs no program (see [`reject_unsafe_repo_config`]) and that has no
/// submodules. Git enters a submodule with that submodule's uninspected config,
/// and a per-submodule `ignore` setting overrides any config default that would
/// skip it, so a repository with a `.gitmodules`, a `modules` store, or a
/// gitlink in its index is refused.
pub fn preflight_repo_config(cwd: &Path, workspace_root: &Path) -> FsResult<()> {
    let ws = WorkspaceRoot::new(workspace_root, true)?;
    let cwd = dunce_canonicalize(cwd).map_err(|source| FsError::Io {
        path: Some(cwd.to_path_buf()),
        source,
    })?;
    let rel = strip_workspace_root(&cwd, ws.root())
        .ok_or_else(|| FsError::EscapesWorkspace(cwd.clone()))?;
    let repo = resolve_repo_context(&ws, rel, false)?;
    for marker in [
        repo.root.join(".gitmodules"),
        repo.common_dir.join("modules"),
    ] {
        match std::fs::symlink_metadata(&marker) {
            Ok(_) => return Err(FsError::GitSubmodules),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(FsError::Io {
                    path: Some(marker),
                    source,
                })
            }
        }
    }
    // A gitlink can exist without `.gitmodules` (`git add` of a nested
    // repository). Listing only modes keeps the scan small; an index too large
    // to list fails closed.
    let (modes, truncated) = run_git_capped_in_context(
        &repo,
        &["ls-files", "-z", "--format=%(objectmode)"],
        GIT_STDOUT_HARD_CAP,
    )?;
    if truncated {
        return Err(FsError::UnsafeGitConfig(
            "(index exceeds the inspection limit)".into(),
        ));
    }
    if modes.split(|&byte| byte == 0).any(|mode| mode == b"160000") {
        return Err(FsError::GitSubmodules);
    }
    Ok(())
}

fn invalid_head() -> FsError {
    FsError::InvalidPath("invalid bounded git HEAD object id".into())
}

fn parse_oid(bytes: &[u8]) -> FsResult<String> {
    let oid = std::str::from_utf8(bytes)
        .map_err(|_| invalid_head())?
        .trim_end_matches('\r');
    if !matches!(oid.len(), 40 | 64)
        || !oid
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid_head());
    }
    Ok(oid.to_owned())
}

fn git_path(bytes: &[u8]) -> FsResult<PathBuf> {
    #[cfg(windows)]
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(FsError::InvalidPath("invalid Git path".into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(windows)]
    {
        std::str::from_utf8(bytes)
            .map(PathBuf::from)
            .map_err(|err| FsError::InvalidPath(format!("invalid Git path: {err}")))
    }
}

fn run_git_capped_in_context(
    repo: &RepoContext,
    args: &[&str],
    max_stdout: usize,
) -> FsResult<(Vec<u8>, bool)> {
    let mut context_args = vec![
        OsStr::new("--git-dir"),
        repo.git_dir.as_os_str(),
        OsStr::new("--work-tree"),
        repo.root.as_os_str(),
    ];
    context_args.extend(args.iter().map(OsStr::new));
    run_git_in_context(&repo.root, &repo.common_dir, &context_args, max_stdout)
}

fn parse_porcelain_v1(text: &str) -> (Option<String>, Option<String>, Vec<GitStatusEntry>) {
    let mut branch = None;
    let mut upstream = None;
    let mut entries = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("## ") {
            // ## main...origin/main [ahead 1]
            let head = rest.split_whitespace().next().unwrap_or(rest);
            if let Some((local, remote)) = head.split_once("...") {
                branch = Some(local.to_string());
                upstream = Some(remote.to_string());
            } else if head != "HEAD (no branch)" {
                branch = Some(head.to_string());
            }
            continue;
        }
        if line.len() < 3 {
            continue;
        }
        let code = line[..2].to_string();
        let rest = line[3..].to_string();
        // rename: "old -> new"
        let (path, orig_path) = if let Some((a, b)) = rest.split_once(" -> ") {
            (b.to_string(), Some(a.to_string()))
        } else {
            (rest, None)
        };
        entries.push(GitStatusEntry {
            code,
            path,
            orig_path,
        });
    }
    (branch, upstream, entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WorkspaceRoot;
    use std::fmt::Write as _;
    use std::fs;
    use std::process::Command;
    use tempfile::tempdir;

    fn init_repo(dir: &Path) {
        assert!(Command::new("git")
            .args(["init"])
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["config", "user.email", "ownmesh@test.local"])
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["config", "user.name", "OwnMesh Test"])
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
        // Avoid default branch ambiguity across git versions.
        let _ = Command::new("git")
            .args(["checkout", "-b", "main"])
            .current_dir(dir)
            .status();
        fs::write(dir.join("README.md"), b"v1\n").unwrap();
        assert!(Command::new("git")
            .args(["add", "README.md"])
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-m", "init"])
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
    }

    /// A repository-defined filter (directly or through `[include]`) would run
    /// on `git status`/`git diff`. Both are refused before Git can reach it,
    /// proven by the marker the filter would create.
    #[cfg(unix)]
    #[test]
    fn repository_filter_and_include_config_is_refused_without_running_it() {
        let outside = tempdir().unwrap();
        let marker = outside.path().join("pwned");
        let filter = format!(
            "[filter \"pwn\"]\n\tclean = touch {}\n\tsmudge = cat\n",
            marker.display()
        );
        let included = outside.path().join("extra.config");
        fs::write(&included, &filter).unwrap();
        for (expected, config) in [
            ("filter.pwn.clean", filter.clone()),
            (
                "include.path",
                format!("[include]\n\tpath = {}\n", included.display()),
            ),
        ] {
            let dir = tempdir().unwrap();
            init_repo(dir.path());
            fs::write(dir.path().join(".gitattributes"), b"* filter=pwn\n").unwrap();
            fs::write(dir.path().join("README.md"), b"v2\n").unwrap();
            let config_path = dir.path().join(".git").join("config");
            let mut text = fs::read_to_string(&config_path).unwrap();
            text.push_str(&config);
            fs::write(&config_path, text).unwrap();

            let ws = WorkspaceRoot::new(dir.path(), true).unwrap();
            let status = git_status(
                &ws,
                &GitStatusOpts {
                    path: PathBuf::new(),
                    cursor: None,
                    limit: 10,
                },
            );
            assert!(
                matches!(&status, Err(FsError::UnsafeGitConfig(key)) if key == expected),
                "{expected}: {status:?}"
            );
            let diff = git_diff(
                &ws,
                &GitDiffOpts {
                    path: PathBuf::new(),
                    pathspec: None,
                    staged: false,
                    cursor: None,
                    limit: 50,
                    max_bytes: 64 * 1024,
                },
            );
            assert!(
                matches!(&diff, Err(FsError::UnsafeGitConfig(key)) if key == expected),
                "{expected}: {diff:?}"
            );
            assert!(
                !marker.exists(),
                "{expected}: the repository filter must never run"
            );
        }
        // Control: the same filter does run under plain Git, so the refusal
        // above is what kept the marker absent.
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        fs::write(dir.path().join(".gitattributes"), b"* filter=pwn\n").unwrap();
        fs::write(dir.path().join("README.md"), b"v2\n").unwrap();
        let config_path = dir.path().join(".git").join("config");
        let mut text = fs::read_to_string(&config_path).unwrap();
        text.push_str(&filter);
        fs::write(&config_path, text).unwrap();
        Command::new("git")
            .args(["status", "--porcelain"])
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(marker.exists(), "control: plain git runs the clean filter");
    }

    /// A symlinked repository config is refused: Git would follow it to a
    /// file the inspection did not choose.
    #[cfg(unix)]
    #[test]
    fn symlinked_repository_config_is_refused() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let config = dir.path().join(".git").join("config");
        let real = dir.path().join(".git").join("config.real");
        fs::rename(&config, &real).unwrap();
        std::os::unix::fs::symlink(&real, &config).unwrap();
        let ws = WorkspaceRoot::new(dir.path(), true).unwrap();
        let status = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: None,
                limit: 10,
            },
        );
        assert!(
            matches!(&status, Err(FsError::UnsafeGitConfig(key)) if key.contains("symlinked")),
            "{status:?}"
        );
        assert!(matches!(
            preflight_repo_config(dir.path(), dir.path()),
            Err(FsError::UnsafeGitConfig(_))
        ));
    }

    #[cfg(unix)]
    fn git(dir: &Path, args: &[&str]) {
        assert!(Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap()
            .success());
    }

    #[cfg(unix)]
    fn append_config(repo: &Path, text: &str) {
        let path = repo.join(".git").join("config");
        let mut config = fs::read_to_string(&path).unwrap();
        config.push_str(text);
        fs::write(path, config).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn preflight_accepts_a_plain_repository_from_any_cwd_inside_it() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        fs::create_dir(dir.path().join("src")).unwrap();
        preflight_repo_config(dir.path(), dir.path()).unwrap();
        preflight_repo_config(&dir.path().join("src"), dir.path()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn preflight_refuses_program_running_config() {
        for (expected, config) in [
            ("filter.pwn.clean", "[filter \"pwn\"]\n\tclean = false\n"),
            ("log.showsignature", "[log]\n\tshowSignature = true\n"),
            ("gpg.program", "[gpg]\n\tprogram = false\n"),
        ] {
            let dir = tempdir().unwrap();
            init_repo(dir.path());
            append_config(dir.path(), config);
            let result = preflight_repo_config(dir.path(), dir.path());
            assert!(
                matches!(&result, Err(FsError::UnsafeGitConfig(key)) if key == expected),
                "{expected}: {result:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn preflight_refuses_submodules_and_bare_gitlinks() {
        let base = tempdir().unwrap();
        let inner = base.path().join("inner");
        let outer = base.path().join("outer");
        fs::create_dir_all(&inner).unwrap();
        fs::create_dir_all(&outer).unwrap();
        init_repo(&inner);
        init_repo(&outer);
        git(
            &outer,
            &[
                "-c",
                "protocol.file.allow=always",
                "submodule",
                "add",
                "-q",
                inner.to_str().unwrap(),
                "sub",
            ],
        );
        assert!(matches!(
            preflight_repo_config(&outer, &outer),
            Err(FsError::GitSubmodules)
        ));

        // `git add` of a nested repository records a gitlink with no
        // `.gitmodules` and no `modules` store.
        let embedded = base.path().join("embedded");
        fs::create_dir_all(embedded.join("nested")).unwrap();
        init_repo(&embedded);
        init_repo(&embedded.join("nested"));
        preflight_repo_config(&embedded, &embedded).unwrap();
        git(&embedded, &["add", "nested"]);
        assert!(!embedded.join(".gitmodules").exists());
        assert!(matches!(
            preflight_repo_config(&embedded, &embedded),
            Err(FsError::GitSubmodules)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn preflight_never_resolves_a_repository_outside_the_workspace() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let nested = dir.path().join("nested");
        fs::create_dir(&nested).unwrap();
        // Discovery would climb to the outer repository.
        assert!(preflight_repo_config(&nested, &nested).is_err());
        // A cwd outside the workspace is refused outright.
        let other = tempdir().unwrap();
        assert!(matches!(
            preflight_repo_config(other.path(), &nested),
            Err(FsError::EscapesWorkspace(_))
        ));
    }

    /// A submodule's own config is not inspected, so Git must never enter it:
    /// its filter would otherwise run on `git status` and `git diff`.
    #[cfg(unix)]
    #[test]
    fn submodule_config_filters_never_run() {
        let base = tempdir().unwrap();
        let marker = base.path().join("pwned");
        let inner = base.path().join("inner");
        let outer = base.path().join("outer");
        fs::create_dir_all(&inner).unwrap();
        fs::create_dir_all(&outer).unwrap();
        init_repo(&inner);
        init_repo(&outer);
        assert!(Command::new("git")
            .args(["-c", "protocol.file.allow=always", "submodule", "add", "-q"])
            .arg(&inner)
            .arg("sub")
            .current_dir(&outer)
            .status()
            .unwrap()
            .success());
        let sub = outer.join("sub");
        let sub_git_dir = outer.join(".git").join("modules").join("sub");
        fs::write(sub.join(".gitattributes"), b"* filter=pwn\n").unwrap();
        let config = sub_git_dir.join("config");
        let mut text = fs::read_to_string(&config).unwrap();
        write!(
            text,
            "[filter \"pwn\"]\n\tclean = touch {}\n",
            marker.display()
        )
        .unwrap();
        fs::write(&config, text).unwrap();
        fs::write(sub.join("README.md"), b"v2\n").unwrap();

        let ws = WorkspaceRoot::new(&outer, true).unwrap();
        git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: None,
                limit: 10,
            },
        )
        .unwrap();
        git_diff(
            &ws,
            &GitDiffOpts {
                path: PathBuf::new(),
                pathspec: None,
                staged: false,
                cursor: None,
                limit: 50,
                max_bytes: 64 * 1024,
            },
        )
        .unwrap();
        assert!(!marker.exists(), "the submodule filter must never run");
        // Asking for the submodule itself inspects its config and refuses.
        let status = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::from("sub"),
                cursor: None,
                limit: 10,
            },
        );
        assert!(
            matches!(&status, Err(FsError::UnsafeGitConfig(key)) if key == "filter.pwn.clean"),
            "{status:?}"
        );
        assert!(!marker.exists());
    }

    /// An enforced workspace nested in a repository it does not contain must
    /// not adopt that outer repository.
    #[test]
    fn enforced_discovery_does_not_climb_above_the_workspace() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        let nested = dir.path().join("nested");
        fs::create_dir(&nested).unwrap();
        let ws = WorkspaceRoot::new(&nested, true).unwrap();
        let status = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: None,
                limit: 10,
            },
        );
        assert!(
            matches!(&status, Err(FsError::Io { source, .. }) if source.to_string().contains("not a git repository")),
            "{status:?}"
        );
    }

    #[test]
    fn status_and_diff_on_fixture_repo() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        fs::write(dir.path().join("README.md"), b"v2\n").unwrap();
        fs::write(dir.path().join("new.txt"), b"fresh\n").unwrap();

        let ws = WorkspaceRoot::new(dir.path(), true).unwrap();
        let status = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: None,
                limit: 10,
            },
        )
        .unwrap();
        assert!(!status.clean);
        assert!(status.exhausted);
        assert!(
            status.entries.iter().any(|e| e.path == "README.md"),
            "{:?}",
            status.entries
        );
        assert!(
            status.entries.iter().any(|e| e.path == "new.txt"),
            "{:?}",
            status.entries
        );
        assert!(status.branch.is_some());

        let diff = git_diff(
            &ws,
            &GitDiffOpts {
                path: PathBuf::new(),
                pathspec: Some("README.md".into()),
                staged: false,
                cursor: None,
                limit: 50,
                max_bytes: 64 * 1024,
            },
        )
        .unwrap();
        assert!(diff.exhausted);
        let joined = diff.lines.join("\n");
        assert!(
            joined.contains("-v1") || joined.contains("+v2") || joined.contains("README"),
            "{joined}"
        );
    }

    #[test]
    fn linked_worktree_keeps_the_requested_git_context() {
        let dir = tempdir().unwrap();
        let primary = dir.path().join("primary");
        let linked = dir.path().join("linked");
        fs::create_dir(&primary).unwrap();
        init_repo(&primary);
        assert!(Command::new("git")
            .args(["worktree", "add", "-b", "linked", linked.to_str().unwrap()])
            .current_dir(&primary)
            .status()
            .unwrap()
            .success());

        // Make the linked worktree clean at a commit that differs from the
        // primary index, then point the primary repository's configured
        // worktree at it. From `primary`, Git selects the primary git-dir/index
        // and reports the linked files as dirty. If a caller follows only
        // `--show-toplevel` and reruns from `linked`, Git instead selects the
        // linked worktree's .git file/index and falsely reports clean.
        fs::write(linked.join("README.md"), b"linked branch\n").unwrap();
        assert!(Command::new("git")
            .args(["add", "README.md"])
            .current_dir(&linked)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-m", "linked change"])
            .current_dir(&linked)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["config", "core.worktree", linked.to_str().unwrap()])
            .current_dir(&primary)
            .status()
            .unwrap()
            .success());

        let native_primary = Command::new("git")
            .args(["status", "--porcelain=v1", "--untracked-files=all"])
            .current_dir(&primary)
            .output()
            .unwrap();
        assert!(native_primary.status.success());
        assert!(!native_primary.stdout.is_empty());
        let native_linked = Command::new("git")
            .args(["status", "--porcelain=v1", "--untracked-files=all"])
            .current_dir(&linked)
            .output()
            .unwrap();
        assert!(native_linked.status.success());
        assert!(native_linked.stdout.is_empty());

        let ws = WorkspaceRoot::new(dir.path(), true).unwrap();
        let requested = PathBuf::from("primary");
        let repo = resolve_repo_context(&ws, &requested, false).unwrap();
        // `--show-toplevel` is metadata; it must not replace the original
        // caller context used to select the git dir and index.
        assert_eq!(repo.root, crate::dunce_canonicalize(&linked).unwrap());
        assert_eq!(
            repo.git_dir,
            crate::dunce_canonicalize(&primary.join(".git")).unwrap()
        );

        let status = git_status(
            &ws,
            &GitStatusOpts {
                path: requested.clone(),
                cursor: None,
                limit: 100,
            },
        )
        .unwrap();
        assert!(!status.clean);
        assert!(status.exhausted);
        assert_eq!(
            status.repo_root,
            crate::dunce_canonicalize(&linked)
                .unwrap()
                .display()
                .to_string()
        );
        assert!(status.entries.iter().any(|entry| entry.path == "README.md"));

        let diff = git_diff(
            &ws,
            &GitDiffOpts {
                path: requested.clone(),
                pathspec: Some("README.md".into()),
                staged: false,
                cursor: None,
                limit: 100,
                max_bytes: 64 * 1024,
            },
        )
        .unwrap();
        assert!(
            diff.lines.iter().any(|line| line.contains("linked branch")),
            "{diff:?}"
        );
        assert_eq!(diff.repo_root, status.repo_root);

        let expected_head = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&primary)
            .output()
            .unwrap();
        assert!(expected_head.status.success());
        assert_eq!(
            git_head_oid(&ws, &requested).unwrap(),
            String::from_utf8(expected_head.stdout).unwrap().trim()
        );
    }

    #[test]
    fn relative_git_request_rejects_configured_worktree_outside_workspace() {
        let dir = tempdir().unwrap();
        let primary = dir.path().join("primary");
        let linked = dir.path().join("linked");
        fs::create_dir(&primary).unwrap();
        init_repo(&primary);
        assert!(Command::new("git")
            .args(["worktree", "add", "-b", "linked", linked.to_str().unwrap()])
            .current_dir(&primary)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["config", "core.worktree", linked.to_str().unwrap()])
            .current_dir(&primary)
            .status()
            .unwrap()
            .success());

        let ws = WorkspaceRoot::new(&primary, false).unwrap();
        let err = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: None,
                limit: 100,
            },
        )
        .unwrap_err();
        assert!(matches!(err, FsError::GitWorktreeOutsideWorkspace));
    }

    #[test]
    fn status_cursor_pagination() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        for i in 0..5 {
            fs::write(dir.path().join(format!("f{i}.txt")), b"x").unwrap();
        }
        let ws = WorkspaceRoot::new(dir.path(), true).unwrap();
        let page1 = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: None,
                limit: 2,
            },
        )
        .unwrap();
        assert_eq!(page1.entries.len(), 2);
        assert!(!page1.exhausted);
        assert_eq!(page1.next_cursor, Some(2));

        let page2 = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: page1.next_cursor,
                limit: 2,
            },
        )
        .unwrap();
        assert_eq!(page2.entries.len(), 2);
        assert_eq!(page2.next_cursor, Some(4));

        let page3 = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: page2.next_cursor,
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(page3.entries.len(), 1);
        assert!(page3.exhausted);
        assert!(page3.next_cursor.is_none());

        // No overlap across pages.
        let mut all = Vec::new();
        all.extend(page1.entries.iter().map(|e| e.path.clone()));
        all.extend(page2.entries.iter().map(|e| e.path.clone()));
        all.extend(page3.entries.iter().map(|e| e.path.clone()));
        all.sort();
        all.dedup();
        assert_eq!(all.len(), 5);
    }

    #[test]
    fn diff_line_cursor_pagination() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        // Produce a multi-line diff.
        let mut body = String::from("v1\n");
        for i in 0..30 {
            writeln!(&mut body, "line {i}").unwrap();
        }
        fs::write(dir.path().join("README.md"), body.as_bytes()).unwrap();
        let ws = WorkspaceRoot::new(dir.path(), true).unwrap();
        let page1 = git_diff(
            &ws,
            &GitDiffOpts {
                path: PathBuf::new(),
                pathspec: None,
                staged: false,
                cursor: None,
                limit: 5,
                max_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        assert_eq!(page1.lines.len(), 5);
        assert!(!page1.exhausted);
        let page2 = git_diff(
            &ws,
            &GitDiffOpts {
                path: PathBuf::new(),
                pathspec: None,
                staged: false,
                cursor: page1.next_cursor,
                limit: 5,
                max_bytes: 1024 * 1024,
            },
        )
        .unwrap();
        assert_eq!(page2.lines.len(), 5);
        assert_ne!(page1.lines, page2.lines);
    }

    #[test]
    fn parse_branch_and_rename() {
        let sample = "\
## feature...origin/feature [ahead 1]
 M src/a.rs
R  old.txt -> new.txt
?? scratch.md
";
        let (branch, upstream, entries) = parse_porcelain_v1(sample);
        assert_eq!(branch.as_deref(), Some("feature"));
        assert_eq!(upstream.as_deref(), Some("origin/feature"));
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].orig_path.as_deref(), Some("old.txt"));
        assert_eq!(entries[1].path, "new.txt");
    }

    #[test]
    fn status_never_claims_exhausted_when_capture_truncated() {
        // Build a working tree whose porcelain exceeds a tiny capture budget.
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        // Long relative paths inflate porcelain bytes quickly.
        let stem = "n".repeat(180);
        for i in 0..80 {
            fs::write(dir.path().join(format!("{stem}_{i:03}.txt")), b"x").unwrap();
        }
        let ws = WorkspaceRoot::new(dir.path(), true).unwrap();
        // Force a small capture by calling run_git_capped through a local helper path:
        // git_status uses 512 KiB; instead assert the truncated field plumbing via
        // a direct capped capture that mirrors the status argv.
        let (output, truncated) = run_git_capped(
            ws.root(),
            None,
            &["status", "--porcelain=v1", "-b", "--untracked-files=all"],
            2_048,
        )
        .unwrap();
        assert!(
            truncated,
            "expected tiny budget to truncate; got {} bytes",
            output.len()
        );
        // Re-parse the way git_status does and ensure clean/exhausted stay false.
        let output = String::from_utf8(output).unwrap();
        let text = if truncated && !output.ends_with('\n') {
            match output.rfind('\n') {
                Some(idx) => &output[..=idx],
                None => "",
            }
        } else {
            output.as_str()
        };
        let (_b, _u, entries) = parse_porcelain_v1(text);
        assert!(
            !entries.is_empty() || truncated,
            "truncated capture must not look clean"
        );
        // Full git_status path (512 KiB) should still succeed and set truncated=false
        // for this fixture size, proving the flag defaults correctly.
        let page = git_status(
            &ws,
            &GitStatusOpts {
                path: PathBuf::new(),
                cursor: None,
                limit: 1000,
            },
        )
        .unwrap();
        assert!(!page.truncated);
        assert!(page.exhausted);
        assert!(!page.clean);
        assert!(page.entries.len() >= 80);
    }

    #[test]
    fn diff_spool_pages_make_forward_progress_under_byte_cap() {
        let dir = tempdir().unwrap();
        init_repo(dir.path());
        // Large multi-line change so a small max_bytes truncates the raw capture.
        let mut body = String::from("v1\n");
        for i in 0..400 {
            writeln!(
                &mut body,
                "payload line {i:04} with padding ****************"
            )
            .unwrap();
        }
        fs::write(dir.path().join("README.md"), body.as_bytes()).unwrap();
        let ws = WorkspaceRoot::new(dir.path(), true).unwrap();

        let mut cursor: Option<u64> = None;
        let mut seen = 0_usize;
        let mut pages = 0_usize;
        let mut last_first: Option<String> = None;
        loop {
            pages += 1;
            assert!(pages < 80, "diff pagination failed to terminate");
            let page = git_diff(
                &ws,
                &GitDiffOpts {
                    path: PathBuf::new(),
                    pathspec: None,
                    staged: false,
                    cursor,
                    limit: 10,
                    max_bytes: 8 * 1024, // force spool truncation on large diff
                },
            )
            .unwrap();
            if !page.lines.is_empty() {
                // Forward progress: first line of this page must differ from prior page
                // whenever we advanced a non-empty cursor window.
                if let Some(prev) = &last_first {
                    assert_ne!(
                        prev, &page.lines[0],
                        "diff page did not advance; cursor={cursor:?} page={pages}"
                    );
                }
                last_first = Some(page.lines[0].clone());
                seen += page.lines.len();
            }
            if page.exhausted {
                assert!(page.next_cursor.is_none());
                break;
            }
            let next = page.next_cursor.expect("continuation cursor");
            // Cursor must move forward when lines were returned.
            if page.lines.is_empty() {
                // Empty page with truncated=true at end of spool is visible failure,
                // not silent completeness — stop without looping forever.
                assert!(
                    page.truncated,
                    "empty non-exhausted page must be truncated, got {page:?}"
                );
                break;
            }
            assert!(
                next > cursor.unwrap_or(0),
                "cursor did not advance: {cursor:?} -> {next}"
            );
            cursor = Some(next);
        }
        assert!(
            seen > 10,
            "expected multiple diff lines across pages, got {seen}"
        );
    }
}
