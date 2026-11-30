//! Vetted developer commands for the Developer preset.
//!
//! [`is_safe_dev_command`] recognizes structured argv that only inspects or
//! verifies a workspace (`git status`, `cargo check`, `rg`, `ls`, ...). The
//! resulting [`TAG_SAFE_DEV_COMMAND`] is a server-computed machine fact; it
//! never authorizes anything alone. The Developer preset auto-allows a tagged
//! command only when the daemon also attaches an enforceable OS sandbox and
//! tags [`TAG_SANDBOX_ENFORCED`], because verification tools such as
//! `cargo test` still execute workspace code (build scripts, tests).
//!
//! Classification is deliberately narrow and fails closed: bare program names
//! only (a path could name a workspace payload), no interpreters or shells, no
//! global options before a subcommand, no code-execution, pager, output, or
//! config-relocation flags, and no argument that names an execution trap.

use crate::is_execution_trap_path;

/// Tag for structured argv vetted by [`is_safe_dev_command`].
pub const TAG_SAFE_DEV_COMMAND: &str = "safe_dev_command";

/// Tag the daemon sets only when the launch carries a sandbox profile the host
/// can enforce (launch fails closed otherwise).
pub const TAG_SANDBOX_ENFORCED: &str = "sandbox_enforced";

/// Read-only tools whose argv cannot execute code or write files.
const PLAIN_TOOLS: &[&str] = &[
    "ls", "cat", "head", "tail", "wc", "pwd", "stat", "du", "grep", "diff",
];
const GIT_SUBCOMMANDS: &[&str] = &[
    "status",
    "diff",
    "log",
    "show",
    "rev-parse",
    "ls-files",
    "blame",
    "shortlog",
    "describe",
];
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
];
const CARGO_SUBCOMMANDS: &[&str] = &["check", "test", "clippy", "tree", "metadata"];
const CARGO_REJECTED_FLAGS: &[&str] = &["--config", "--fix", "-Z"];
const RG_REJECTED_FLAGS: &[&str] = &["--pre", "--pre-glob", "--search-zip", "--hostname-bin"];
/// Flags rejected for every tool (`-c`/`-e` code evaluation and exec hooks).
const UNIVERSAL_REJECTED: &[&str] = &["-c", "-e", "--eval", "--exec", "-exec", "--execute"];

/// True when `program args…` is a vetted inspection/verification command.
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
        "git" => subcommand_is_safe(args, GIT_SUBCOMMANDS, GIT_REJECTED_FLAGS),
        "cargo" => subcommand_is_safe(args, CARGO_SUBCOMMANDS, CARGO_REJECTED_FLAGS),
        "rg" => !args
            .iter()
            .any(|arg| has_flag(arg, RG_REJECTED_FLAGS) || short_bundle_contains(arg, 'z')),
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
/// such as `git -c`, `git -C`, or `cargo +toolchain` are refused) and no later
/// argument may carry a rejected flag.
fn subcommand_is_safe(args: &[String], subcommands: &[&str], rejected: &[&str]) -> bool {
    let Some((subcommand, rest)) = args.split_first() else {
        return false;
    };
    subcommands.contains(&subcommand.as_str()) && !rest.iter().any(|arg| has_flag(arg, rejected))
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

fn short_bundle_contains(arg: &str, letter: char) -> bool {
    arg.strip_prefix('-')
        .is_some_and(|rest| !rest.starts_with('-') && rest.contains(letter))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn safe(program: &str, args: &[&str]) -> bool {
        let args: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        is_safe_dev_command(program, &args)
    }

    #[test]
    fn inspection_and_verification_commands_are_tagged() {
        assert!(safe("git", &["status"]));
        assert!(safe("git", &["diff", "--stat", "HEAD~1"]));
        assert!(safe("git", &["log", "--oneline", "-n", "5"]));
        assert!(safe("cargo", &["check", "--all-targets"]));
        assert!(safe(
            "cargo",
            &["test", "-p", "ownmesh-policy", "--", "--nocapture"]
        ));
        assert!(safe("rg", &["-n", "TODO", "src"]));
        assert!(safe("ls", &["-la"]));
        assert!(safe("cat", &["README.md"]));
        assert!(safe("GIT.EXE", &["status"]));
    }

    #[test]
    fn evaluation_flags_interpreters_and_shells_are_rejected() {
        assert!(!safe("git", &["-c", "core.pager=sh", "log"]));
        assert!(!safe("git", &["log", "-c"]));
        assert!(!safe("rg", &["-e", "pattern"]));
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
        assert!(!safe("git", &["diff", "--ext-diff"]));
        assert!(!safe("git", &["diff", "--output=out.patch"]));
        assert!(!safe("git", &["log", "--textconv"]));
        assert!(!safe("git", &[]));
        assert!(!safe("cargo", &["+nightly", "check"]));
        assert!(!safe(
            "cargo",
            &["check", "--config", "build.rustc-wrapper='x'"]
        ));
        assert!(!safe("cargo", &["check", "-Zunstable-options"]));
        assert!(!safe("cargo", &["clippy", "--fix"]));
        assert!(!safe("rg", &["--pre", "cat", "x"]));
        assert!(!safe("rg", &["--pre=cat", "x"]));
        assert!(!safe("rg", &["-iz", "x"]));
        assert!(!safe("rg", &["--hostname-bin", "/bin/sh", "x"]));
    }

    #[test]
    fn path_named_programs_and_execution_traps_are_rejected() {
        assert!(!safe("./git", &["status"]));
        assert!(!safe("/usr/bin/git", &["status"]));
        assert!(!safe("bin\\git.exe", &["status"]));
        assert!(!safe("", &[]));
        assert!(!safe("cat", &[".git/hooks/pre-commit"]));
        assert!(!safe("git", &["diff", "--", ".vscode/settings.json"]));
        assert!(!safe("cat", &["Makefile"]));
        assert!(!safe("cat", &["a\0b"]));
    }
}
