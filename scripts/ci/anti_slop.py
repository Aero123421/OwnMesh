#!/usr/bin/env python3
"""Automated anti-slop CI gate (Issues #382 / #383).

Dependency-free Python 3 gate enforcing monotonic ratchets on:
1. Source file LOC ceilings under `crates/**/*.rs` and `packages/**/*.ts`
   (excluding `node_modules/`, `target/`, `dist/`):
   - Production files: <= 600 LOC for new files.
   - Test files: <= 1000 LOC for new files.
   - Pre-existing files above ceiling: ratcheted monotonically
     (`current_loc <= ratchet["oversized_files"][path]`).
2. Rust `#[allow(` and `#![allow(` attribute occurrences across `crates/**/*.rs`:
   - Ratcheted monotonically (`total <= ratchet["rust_allow_count"]`).

Usage:
    python3 scripts/ci/anti_slop.py
    python3 scripts/ci/anti_slop.py --update-ratchet
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_RATCHET_PATH = Path(__file__).resolve().with_name("anti_slop_ratchet.json")

SCHEMA_VERSION = 1
PROD_LOC_CEILING = 600
TEST_LOC_CEILING = 1000
EXCLUDED_DIRS = frozenset({"node_modules", "target", "dist"})
ALLOW_PATTERN = re.compile(r"#!?\[allow\(")


def is_test_file(rel_posix: str) -> bool:
    """Return True if a relative POSIX path represents a Rust or TypeScript test file."""
    parts = Path(rel_posix).parts
    if any(part in ("tests", "__tests__") for part in parts[:-1]):
        return True
    name = parts[-1]
    if name.endswith((".test.ts", ".spec.ts", "_test.rs", "_tests.rs")):
        return True
    return name == "tests.rs"


def iter_source_files(root: Path) -> list[tuple[str, Path]]:
    """Collect sorted (rel_posix, abs_path) pairs for crates/**/*.rs and packages/**/*.ts."""
    targets = (
        (root / "crates", ".rs"),
        (root / "packages", ".ts"),
    )
    found: list[tuple[str, Path]] = []
    for base_dir, suffix in targets:
        if not base_dir.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
            for filename in sorted(filenames):
                if not filename.endswith(suffix):
                    continue
                abs_path = Path(dirpath) / filename
                rel_posix = abs_path.relative_to(root).as_posix()
                found.append((rel_posix, abs_path))
    found.sort(key=lambda item: item[0])
    return found


def count_loc(text: str) -> int:
    """Return physical line count of a source file."""
    return len(text.splitlines())


def count_rust_allows(text: str) -> int:
    """Count `#[allow(` and `#![allow(` occurrences in Rust source text."""
    return len(ALLOW_PATTERN.findall(text))


def scan_repo(root: Path) -> dict:
    """Scan all in-scope source files and compute LOC and Rust allow metrics."""
    files: dict[str, dict] = {}
    oversized: dict[str, int] = {}
    rust_allow_count = 0

    for rel_posix, abs_path in iter_source_files(root):
        text = abs_path.read_text(encoding="utf-8", errors="replace")
        loc = count_loc(text)
        test_flag = is_test_file(rel_posix)
        ceiling = TEST_LOC_CEILING if test_flag else PROD_LOC_CEILING
        files[rel_posix] = {
            "loc": loc,
            "is_test": test_flag,
            "ceiling": ceiling,
        }
        if loc > ceiling:
            oversized[rel_posix] = loc
        if rel_posix.startswith("crates/") and rel_posix.endswith(".rs"):
            rust_allow_count += count_rust_allows(text)

    return {
        "files": files,
        "oversized_files": dict(sorted(oversized.items())),
        "rust_allow_count": rust_allow_count,
    }


def build_ratchet(scan: dict) -> dict:
    """Build the serializable ratchet document from a repo scan."""
    return {
        "schema_version": SCHEMA_VERSION,
        "ceilings": {
            "prod_loc": PROD_LOC_CEILING,
            "test_loc": TEST_LOC_CEILING,
        },
        "rust_allow_count": scan["rust_allow_count"],
        "oversized_files": dict(sorted(scan["oversized_files"].items())),
    }


def check_ratchet(scan: dict, ratchet: dict) -> tuple[list[str], list[str]]:
    """Compare current scan against ratchet. Returns (violations, tighten_hints)."""
    violations: list[str] = []
    tighten_hints: list[str] = []

    ratcheted_files: dict[str, int] = ratchet.get("oversized_files", {})
    for rel_posix, info in sorted(scan["files"].items()):
        loc = info["loc"]
        ceiling = info["ceiling"]
        kind = "test" if info["is_test"] else "production"
        if rel_posix in ratcheted_files:
            limit = int(ratcheted_files[rel_posix])
            if loc > limit:
                violations.append(
                    f"LOC regression: {rel_posix} has {loc} LOC (ratchet limit: {limit}, "
                    f"{kind} ceiling: {ceiling}) — split or trim before merging"
                )
            elif loc < limit:
                tighten_hints.append(
                    f"{rel_posix}: {limit} -> {loc} LOC"
                )
        elif loc > ceiling:
            violations.append(
                f"LOC ceiling exceeded: {rel_posix} has {loc} LOC "
                f"(max {ceiling} for new {kind} files) — split into smaller modules"
            )

    for rel_posix in sorted(ratcheted_files):
        if rel_posix not in scan["files"]:
            tighten_hints.append(f"{rel_posix}: removed (can drop from ratchet)")

    max_allows = int(ratchet.get("rust_allow_count", 0))
    cur_allows = int(scan["rust_allow_count"])
    if cur_allows > max_allows:
        violations.append(
            f"Rust #[allow(] regression: found {cur_allows} occurrences in crates/**/*.rs "
            f"(ratchet limit: {max_allows}) — fix the underlying warning instead of adding allow"
        )
    elif cur_allows < max_allows:
        tighten_hints.append(f"rust_allow_count: {max_allows} -> {cur_allows}")

    return violations, tighten_hints


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Anti-slop CI ratchet for file LOC ceilings and Rust #[allow(] counts."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (default: auto-detected).",
    )
    parser.add_argument(
        "--ratchet",
        type=Path,
        default=DEFAULT_RATCHET_PATH,
        help="Path to anti_slop_ratchet.json.",
    )
    parser.add_argument(
        "--update-ratchet",
        action="store_true",
        help="Regenerate the ratchet JSON from the current repository state.",
    )
    args = parser.parse_args(argv)

    scan = scan_repo(args.root.resolve())

    if args.update_ratchet:
        ratchet = build_ratchet(scan)
        args.ratchet.parent.mkdir(parents=True, exist_ok=True)
        args.ratchet.write_text(
            json.dumps(ratchet, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        print(
            f"anti-slop: updated {args.ratchet} "
            f"({len(scan['files'])} files scanned, "
            f"{len(ratchet['oversized_files'])} ratcheted oversized files, "
            f"{ratchet['rust_allow_count']} rust allow occurrences)"
        )
        return 0

    if not args.ratchet.is_file():
        print(
            f"anti-slop: ratchet file missing at {args.ratchet} "
            f"(run `python3 scripts/ci/anti_slop.py --update-ratchet`)",
            file=sys.stderr,
        )
        return 1

    ratchet = json.loads(args.ratchet.read_text(encoding="utf-8"))
    violations, tighten_hints = check_ratchet(scan, ratchet)

    if violations:
        print(
            f"anti-slop: FAILED with {len(violations)} violation(s):",
            file=sys.stderr,
        )
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(
        f"anti-slop: OK ({len(scan['files'])} files scanned, "
        f"{len(scan['oversized_files'])} ratcheted oversized, "
        f"{scan['rust_allow_count']}/{ratchet.get('rust_allow_count', 0)} rust allows)"
    )
    if tighten_hints:
        print(
            f"anti-slop: {len(tighten_hints)} metric(s) improved below ratchet "
            "(consider running `python3 scripts/ci/anti_slop.py --update-ratchet`)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
