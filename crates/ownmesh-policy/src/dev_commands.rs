//! Vetted developer commands for the Developer preset.
//!
//! [`is_safe_dev_command`] recognizes structured argv that only inspects
//! workspace metadata (`git status`, metadata-only `git log`, `ls`, `stat`,
//! ...). The resulting
//! [`TAG_SAFE_DEV_COMMAND`] is a server-computed machine fact; it never
//! authorizes anything alone. The Developer preset auto-allows a tagged
//! command only when the daemon also attaches an enforceable read-only OS
//! sandbox and tags [`TAG_SANDBOX_ENFORCED`].
//!
//! Auto-run must not bypass the Developer preset's sensitive-read and
//! execution-trap guards, so the set deliberately excludes content readers
//! (`cat`, `head`, `rg`, `grep`, `diff`, `git diff`/`show`/`blame`,
//! `git log -p`): an operand can be a symlink to a credential or name a path
//! outside the screened set, so their output cannot be screened per file. It
//! also excludes every tool
//! that executes workspace-controlled code or config (`cargo check`/`test`/
//! `clippy` run build scripts and proc-macros; any `cargo` honors a workspace
//! `.cargo/config.toml`).
//!
//! Classification fails closed: bare program names only (a path could name a
//! workspace payload), no interpreters or shells, no global options before a
//! subcommand, exact-match flag allowlists for git subcommands that can print
//! file contents (git accepts abbreviated long options such as `--verb`), and
//! no argument that names an execution trap.

use crate::is_execution_trap_path;

/// Tag for structured argv vetted by [`is_safe_dev_command`].
pub const TAG_SAFE_DEV_COMMAND: &str = "safe_dev_command";

/// Tag the daemon sets only when the launch carries a sandbox profile the host
/// can enforce (launch fails closed otherwise).
pub const TAG_SANDBOX_ENFORCED: &str = "sandbox_enforced";

/// Metadata-only tools: none of them prints file contents.
const PLAIN_TOOLS: &[&str] = &["ls", "wc", "pwd", "stat", "du"];
/// Git subcommands that print no file contents for any argument (paired with
/// [`GIT_REJECTED_FLAGS`]).
const GIT_METADATA_SUBCOMMANDS: &[&str] = &["rev-parse", "ls-files", "shortlog", "describe"];
const GIT_REJECTED_FLAGS: &[&str] = &[
    "--output",
    "--ext-diff",
    "--textconv",
    "--exec-path",
    "--git-dir",
    "--work-tree",
    "--upload-pack",
    "--receive-pack",
    "--open-files-in-pager",
    "--config-env",
    "--help",
];
/// `git status` options; `-v`/`--verbose` (and abbreviations) print diffs.
const GIT_STATUS_FLAGS: &[&str] = &[
    "-s",
    "-b",
    "-z",
    "-u",
    "-uno",
    "-unormal",
    "-uall",
    "-sb",
    "--short",
    "--branch",
    "--long",
    "--porcelain",
    "--untracked-files",
    "--ignored",
    "--ignore-submodules",
    "--show-stash",
    "--ahead-behind",
    "--no-ahead-behind",
    "--renames",
    "--no-renames",
    "--column",
    "--no-column",
];
/// `git log` options that select or format commits without printing patches,
/// diffstats, or pickaxe (`-S`/`-G`) content matches.
const GIT_LOG_FLAGS: &[&str] = &[
    "-n",
    "--oneline",
    "--graph",
    "--decorate",
    "--no-decorate",
    "--all",
    "--branches",
    "--tags",
    "--remotes",
    "--abbrev-commit",
    "--no-abbrev-commit",
    "--reverse",
    "--first-parent",
    "--no-merges",
    "--merges",
    "--name-only",
    "--name-status",
    "--follow",
    "--topo-order",
    "--date-order",
    "--relative-date",
    "--no-color",
    "--max-count",
    "--skip",
    "--since",
    "--until",
    "--after",
    "--before",
    "--author",
    "--committer",
    "--grep",
    "--format",
    "--pretty",
    "--date",
];
/// Listing-only `git branch` options (no positionals: they create branches).
const GIT_BRANCH_FLAGS: &[&str] = &[
    "-a",
    "-r",
    "-v",
    "-vv",
    "-l",
    "--list",
    "--all",
    "--remotes",
    "--verbose",
    "--show-current",
    "--no-color",
    "--sort",
    "--format",
    "--contains",
    "--no-contains",
    "--merged",
    "--no-merged",
    "--points-at",
    "--column",
    "--no-column",
];
/// Flags rejected for every tool (`-c`/`-e` code evaluation and exec hooks).
const UNIVERSAL_REJECTED: &[&str] = &["-c", "-e", "--eval", "--exec", "-exec", "--execute"];

/// True when `program args…` is a vetted read-only inspection command.
#[must_use]
pub fn is_safe_dev_command(program: &str, args: &[String]) -> bool {
    if program.is_empty() || program.contains(['/', '\\']) {
        return false;
    }
    let lowered = program.to_ascii_lowercase();
    let name = lowered.strip_suffix(".exe").unwrap_or(&lowered);
    if args.iter().any(|arg| rejected_anywhere(arg)) {
        return false;
    }
    match name {
        "git" => git_is_safe(args),
        _ => PLAIN_TOOLS.contains(&name),
    }
}

fn rejected_anywhere(arg: &str) -> bool {
    let value = arg.split_once('=').map_or(arg, |(_, value)| value);
    arg.contains('\0')
        || UNIVERSAL_REJECTED.contains(&arg)
        || is_execution_trap_path(arg)
        || is_execution_trap_path(value)
}

/// The first argument must be an allowlisted subcommand (so global options
/// such as `git -c`, `git -C`, or `--git-dir` are refused).
fn git_is_safe(args: &[String]) -> bool {
    let Some((subcommand, rest)) = args.split_first() else {
        return false;
    };
    if rest.iter().any(|arg| has_flag(arg, GIT_REJECTED_FLAGS)) {
        return false;
    }
    match subcommand.as_str() {
        // Any `--ignore-submodules` mode but `all` lets Git enter submodules,
        // whose own config is never inspected.
        "status" => {
            options_allowed(rest, GIT_STATUS_FLAGS, true)
                && !rest.iter().any(|arg| {
                    arg.strip_prefix("--ignore-submodules=")
                        .is_some_and(|mode| mode != "all")
                })
        }
        "log" => options_allowed(rest, GIT_LOG_FLAGS, true),
        "branch" => options_allowed(rest, GIT_BRANCH_FLAGS, false),
        other => GIT_METADATA_SUBCOMMANDS.contains(&other),
    }
}

/// Every option before `--` must be exactly an allowlisted flag, `--flag=value`,
/// `-n<count>`, or `-<count>`. Non-option operands (revisions, pathspecs,
/// option values) are accepted only when `operands` is set.
fn options_allowed(args: &[String], allowed: &[&str], operands: bool) -> bool {
    let mut args = args.iter();
    for arg in args.by_ref() {
        if arg == "--" {
            return operands;
        }
        let ok = if arg.starts_with('-') {
            allowed.iter().any(|flag| {
                arg == flag
                    || (flag.starts_with("--")
                        && arg
                            .strip_prefix(flag)
                            .is_some_and(|rest| rest.starts_with('=')))
            }) || (allowed.contains(&"-n") && is_count_flag(arg))
        } else {
            operands
        };
        if !ok {
            return false;
        }
    }
    true
}

/// `-n<digits>` or `-<digits>` (commit count limits).
fn is_count_flag(arg: &str) -> bool {
    let digits = arg
        .strip_prefix("-n")
        .or_else(|| arg.strip_prefix('-'))
        .unwrap_or_default();
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// `arg` is `flag`, `flag=value`, or (for short flags) `flagvalue`.
fn has_flag(arg: &str, flags: &[&str]) -> bool {
    flags.iter().any(|flag| {
        arg == *flag
            || arg
                .strip_prefix(flag)
                .is_some_and(|rest| rest.starts_with('=') || !flag.starts_with("--"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn safe(program: &str, args: &[&str]) -> bool {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        is_safe_dev_command(program, &args)
    }

    #[test]
    fn metadata_inspection_commands_are_tagged() {
        assert!(safe("git", &["status"]));
        assert!(safe("git", &["status", "--porcelain=v2", "-b"]));
        assert!(safe("git", &["status", "--ignore-submodules"]));
        assert!(safe("git", &["status", "--ignore-submodules=all"]));
        assert!(safe("git", &["log", "--oneline", "-n", "5"]));
        assert!(safe("git", &["log", "-n5", "--format=%H %s", "main"]));
        assert!(safe("git", &["log", "-20", "--name-status", "--", "src"]));
        assert!(safe("git", &["rev-parse", "--show-toplevel"]));
        assert!(safe("git", &["ls-files"]));
        assert!(safe("git", &["shortlog", "-sn"]));
        assert!(safe("git", &["describe", "--tags"]));
        assert!(safe("git", &["branch", "-a", "--sort=-committerdate"]));
        assert!(safe("ls", &["-la"]));
        assert!(safe("pwd", &[]));
        assert!(safe("stat", &["Cargo.toml"]));
        assert!(safe("wc", &["-l", "README.md"]));
        assert!(safe("du", &["-sh", "."]));
        assert!(safe("GIT.EXE", &["status"]));
    }

    #[test]
    fn content_dumpers_and_workspace_code_runners_are_not_tagged() {
        for (program, args) in [
            ("rg", &["-n", "TODO", "src"][..]),
            ("grep", &["-r", "TODO", "."]),
            ("diff", &["a", "b"]),
            ("cat", &["README.md"]),
            ("cat", &["link-to-ssh-key"]),
            ("head", &["README.md"]),
            ("tail", &["README.md"]),
            ("git", &["diff"]),
            ("git", &["diff", "--stat"]),
            ("git", &["show", "HEAD"]),
            ("git", &["blame", "src/lib.rs"]),
            ("git", &["log", "-p"]),
            ("git", &["log", "--patch"]),
            ("git", &["log", "-u"]),
            ("git", &["log", "-U3"]),
            ("git", &["log", "--stat"]),
            ("git", &["log", "-Ssecret"]),
            ("git", &["log", "-G", "token"]),
            ("git", &["log", "--pickaxe-all", "-Sx"]),
            ("git", &["log", "-L", "1,5:src/lib.rs"]),
            ("git", &["log", "--word-diff"]),
            ("git", &["log", "--cc"]),
            ("git", &["log", "--patch-with-stat"]),
            ("git", &["status", "-v"]),
            ("git", &["status", "--verbose"]),
            ("git", &["status", "--verb"]),
            ("git", &["status", "-sv"]),
            ("git", &["status", "--ignore-submodules=none"]),
            ("git", &["status", "--ignore-submodules=dirty"]),
            ("git", &["status", "--ignore-submodules=untracked"]),
            ("git", &["branch", "new-branch"]),
            ("git", &["branch", "-D", "main"]),
            ("git", &["branch", "--edit-description"]),
            ("cargo", &["check"]),
            ("cargo", &["test"]),
            ("cargo", &["clippy"]),
            ("cargo", &["tree"]),
            ("cargo", &["metadata"]),
        ] {
            assert!(!safe(program, args), "{program} {args:?} must ask");
        }
    }

    #[test]
    fn evaluation_flags_interpreters_and_shells_are_rejected() {
        assert!(!safe("git", &["-c", "core.pager=sh", "log"]));
        assert!(!safe("git", &["log", "-c"]));
        assert!(!safe("cat", &["-e", "README.md"]));
        for interpreter in [
            "python3", "node", "sh", "bash", "perl", "ruby", "pwsh", "cmd",
        ] {
            assert!(!safe(interpreter, &["-c", "print(1)"]));
            assert!(!safe(interpreter, &["script"]));
        }
        assert!(!safe("find", &[".", "-exec", "rm", "{}", ";"]));
        assert!(!safe("cargo", &["run"]));
        assert!(!safe("git", &["commit", "-m", "x"]));
        assert!(!safe("git", &["push"]));
    }

    #[test]
    fn global_options_and_tool_escape_flags_are_rejected() {
        assert!(!safe("git", &["-C", "/elsewhere", "status"]));
        assert!(!safe("git", &["--git-dir=/x", "status"]));
        assert!(!safe("git", &["--exec-path=/tmp", "status"]));
        assert!(!safe("git", &["log", "--ext-diff"]));
        assert!(!safe("git", &["log", "--output=out.patch"]));
        assert!(!safe("git", &["log", "--textconv"]));
        assert!(!safe("git", &["ls-files", "--output=x"]));
        assert!(!safe("git", &[]));
    }

    #[test]
    fn path_named_programs_and_execution_traps_are_rejected() {
        assert!(!safe("./git", &["status"]));
        assert!(!safe("/usr/bin/git", &["status"]));
        assert!(!safe("bin\\git.exe", &["status"]));
        assert!(!safe("", &[]));
        assert!(!safe("cat", &[".git/hooks/pre-commit"]));
        assert!(!safe("git", &["log", "--", ".vscode/settings.json"]));
        assert!(!safe("cat", &["Makefile"]));
        assert!(!safe("cat", &["a\0b"]));
    }
}
