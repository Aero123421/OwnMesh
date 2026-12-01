#!/usr/bin/env python3
"""Canonical CI runner (Issue #230).

Single source of truth for suite commands is `scripts/ci/suites.toml`.
`.github/workflows/ci.yml` holds orchestration/permissions/OS only and invokes
each suite via `python3 scripts/ci/run.py <suite>`; CONTRIBUTING.md and local
runs use the same entrypoint. Thin argv-list layer only.

Usage:
    python scripts/ci/run.py hygiene
    python scripts/ci/run.py rust-linux
    python scripts/ci/run.py rust-linux-stateful
    python scripts/ci/run.py typescript
    python scripts/ci/run.py platform-windows
    python scripts/ci/run.py platform-macos
    python scripts/ci/run.py platform --os windows --scope affected
    python scripts/ci/run.py security-fast
    python scripts/ci/run.py security-boundary
    python scripts/ci/run.py scale --suite filesystem
    python scripts/ci/run.py release-policy
    python scripts/ci/run.py tui-i18n
    python scripts/ci/run.py --list
"""

from __future__ import annotations

import argparse
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 fallback (runners use 3.11+)
    import tomli as tomllib  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[2]
SUITES = ROOT / "scripts" / "ci" / "suites.toml"


def load_suites() -> dict:
    with open(SUITES, "rb") as fh:
        return tomllib.load(fh)


def expand_command_argvs(cmd: str, *, has_nextest: bool | None = None) -> list[list[str]]:
    """Expand a canonical suite command into one or more executable argvs.

    - Substitutes `sys.executable` for leading `python3` (portable on Windows).
    - When `cargo-nextest` is available, upgrades the ordinary workspace
      `cargo test --workspace --all-targets --locked ...` command to
      `cargo nextest run --profile ci ...` plus `cargo test --doc --workspace --locked`
      (preserving 100% doctest parity while honoring `.config/nextest.toml`).
    """
    argv = shlex.split(cmd)
    if argv and argv[0] == "python3":
        argv[0] = sys.executable
        return [argv]
    nextest_ready = (shutil.which("cargo-nextest") is not None) if has_nextest is None else has_nextest
    if (
        nextest_ready
        and len(argv) >= 5
        and argv[:5] == ["cargo", "test", "--workspace", "--all-targets", "--locked"]
        and "--" not in argv
    ):
        rest = argv[5:]
        nextest_argv = ["cargo", "nextest", "run", "--profile", "ci", "--workspace", "--all-targets", "--locked", *rest]
        doctest_argv = ["cargo", "test", "--doc", "--workspace", "--locked", *rest]
        return [nextest_argv, doctest_argv]
    return [argv]


def run_command(cmd: str, *, timeout_seconds: float | None = None) -> int:
    deadline = None if timeout_seconds is None else (time.monotonic() + timeout_seconds)
    for argv in expand_command_argvs(cmd):
        print(f"+ {' '.join(argv)}", flush=True)
        remaining: float | None = None
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                print(f"timeout exceeded before starting: {' '.join(argv)}", file=sys.stderr)
                return 124
        try:
            proc = subprocess.run(argv, cwd=str(ROOT), check=False, timeout=remaining)
        except subprocess.TimeoutExpired:
            print(f"command timed out after {timeout_seconds}s: {' '.join(argv)}", file=sys.stderr)
            return 124
        if proc.returncode != 0:
            return proc.returncode
    return 0


def run_suite_commands(
    suite_name: str,
    commands: list[str],
    *,
    timeout_seconds: float | None = None,
) -> int:
    deadline = None if timeout_seconds is None else (time.monotonic() + timeout_seconds)
    for cmd in commands:
        remaining = None if deadline is None else (deadline - time.monotonic())
        if remaining is not None and remaining <= 0:
            print(f"suite {suite_name} timed out before: {cmd}", file=sys.stderr)
            return 124
        code = run_command(cmd, timeout_seconds=remaining)
        if code != 0:
            print(f"suite {suite_name} failed at: {cmd}", file=sys.stderr)
            return code
    return 0


def cmd_rust_linux(suites: dict) -> list[str]:
    return list(suites["rust-linux"]["commands"])


def cmd_rust_linux_stateful(suites: dict) -> list[str]:
    return list(suites["rust-linux-stateful"]["commands"])


def cmd_typescript(suites: dict) -> list[str]:
    return list(suites["typescript"]["commands"])


def cmd_release_policy(suites: dict) -> list[str]:
    return list(suites["release-policy"]["commands"])


def cmd_security_fast(suites: dict) -> list[str]:
    # Single source of truth is scripts/ci/suites.toml [security-fast].
    # CI wraps the same scan in the pinned gitleaks action (upload/summary);
    # local runs execute this canonical command.
    return list(suites["security-fast"]["commands"])


def cmd_security_boundary(suites: dict) -> list[str]:
    return list(suites["security-boundary"]["commands"])


def cmd_platform(suites: dict, os_name: str) -> list[str]:
    # Single source is suites.toml [platform-windows]/[platform-macos].
    # The `platform --os` wrapper exists for local convenience only.
    key = "platform-windows" if os_name == "windows" else "platform-macos"
    return list(suites[key]["commands"])


def cmd_tui_i18n(suites: dict) -> list[str]:
    return list(suites["tui-i18n"]["commands"])


def cmd_workerd_smoke(suites: dict) -> list[str]:
    return list(suites["workerd-smoke"]["commands"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OwnMesh canonical CI runner")
    parser.add_argument("--list", action="store_true", help="list known suites")
    parser.add_argument("suite", nargs="?", help="suite name")
    parser.add_argument("--os", dest="os", default="", help="platform OS for platform suite")
    parser.add_argument("--scope", default="affected", help="affected|full (platform only)")
    parser.add_argument("--suite-name", dest="scale_suite", default="filesystem",
                        help="scale suite name (scale only)")
    args = parser.parse_args(argv)

    suites = load_suites()
    if args.list:
        for name in sorted(suites):
            print(f"{name}: {suites[name].get('description', '')}")
        return 0

    if not args.suite:
        print("unknown suite: (empty)", file=sys.stderr)
        return 2

    commands: list[str] = []
    if args.suite == "hygiene":
        commands = list(suites["hygiene"]["commands"])
    elif args.suite == "rust-linux":
        commands = cmd_rust_linux(suites)
    elif args.suite == "rust-linux-stateful":
        commands = cmd_rust_linux_stateful(suites)
    elif args.suite == "typescript":
        commands = cmd_typescript(suites)
    elif args.suite == "release-policy":
        commands = cmd_release_policy(suites)
    elif args.suite == "platform-windows":
        commands = cmd_platform(suites, "windows")
    elif args.suite == "platform-macos":
        commands = cmd_platform(suites, "macos")
    elif args.suite == "platform":
        if args.os not in ("windows", "macos"):
            print(f"unknown platform os: {args.os!r}", file=sys.stderr)
            return 2
        if args.scope not in ("affected", "full"):
            print(f"unknown scope: {args.scope!r}", file=sys.stderr)
            return 2
        # Affected and full currently resolve to the same canonical
        # suites.toml set (check + affected native link/run evidence).
        # The flag is retained for forward compatibility; both stay
        # single-sourced from suites.toml via cmd_platform.
        commands = cmd_platform(suites, args.os)
    elif args.suite == "security-fast":
        # Changed-range secret scan. Full history scans and full adversarial
        # corpora stay in scheduled security.yml.
        commands = cmd_security_fast(suites)
    elif args.suite == "security-boundary":
        commands = cmd_security_boundary(suites)
    elif args.suite == "tui-i18n":
        commands = cmd_tui_i18n(suites)
    elif args.suite == "workerd-smoke":
        commands = cmd_workerd_smoke(suites)
    elif args.suite == "scale":
        if args.scale_suite == "filesystem":
            commands = list(suites["scale-filesystem"]["commands"])
        else:
            print(f"unknown scale suite: {args.scale_suite!r}", file=sys.stderr)
            return 2
    else:
        print(f"unknown suite: {args.suite!r}", file=sys.stderr)
        return 2

    suite_key = args.suite
    if args.suite == "platform":
        suite_key = "platform-windows" if args.os == "windows" else "platform-macos"
    elif args.suite == "scale":
        suite_key = "scale-filesystem"
    timeout_minutes = suites.get(suite_key, {}).get("timeout_minutes")
    timeout_seconds = float(timeout_minutes) * 60.0 if isinstance(timeout_minutes, (int, float)) and timeout_minutes > 0 else None
    return run_suite_commands(args.suite, commands, timeout_seconds=timeout_seconds)


if __name__ == "__main__":
    raise SystemExit(main())
