#!/usr/bin/env python3
"""Fail-closed change planner for tiered CI (Issue #230 Phase 2).

Outputs booleans consumed by `.github/workflows/ci.yml` via `fromJson`.

Rules (fail-closed):
- workflow_dispatch: full
- push with zero BEFORE SHA or fetch failure: full
- unknown path / planner error / base SHA unknown: full
- `.github/workflows/**`, `scripts/ci/**`, root lock/toolchain/workspace files:
  full or maximum scope
- `spec-bundle/schemas/**`, protocol/catalog/fixture changes:
  Rust + TypeScript + schema compatibility
- security boundary map is conservative vs CODEOWNERS + SECURITY_REVIEW_CHECKLIST

Never silently skip. `full=true` means every gate runs.

Label branching (4th argv, comma-separated PR labels):
- no labels: path-filtered tiers (standard PR behavior, unchanged).
- `review-ready`: full (heavier pre-merge signal).
- `hotfix`: records hotfix:true only; no time gates exist today, so the plan
  stays fail-closed. Reserved branch point for future time-gate exemptions.
- `do-not-merge`: records do_not_merge:true; the `required` aggregator fails.
- every plan sets heavy_deferred:true: scale/e2e/security-deep/strict-SBOM
  stay nightly/weekly/release-only, never PR gates.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_VERSION = 1

# PR label-driven CI (label names are matched case-insensitively after
# stripping whitespace; the raw 4th argv is a comma-separated list).
LABEL_REVIEW_READY = "review-ready"
LABEL_HOTFIX = "hotfix"
LABEL_DO_NOT_MERGE = "do-not-merge"

# Heavy tiers never run as PR gates. They stay nightly/weekly/release-only:
# scale/soak (scale.yml), E2E real-binary (e2e-loopback.yml / release
# candidate E2E), security deep/full-history/strict-SBOM (security.yml
# schedule/dispatch). Every plan sets heavy_deferred=true as machine-readable
# proof; ci.yml must not add these suites to the PR path.

# Root manifests whose change invalidates every tier.
ROOT_FULL_FILES = {
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "clippy.toml",
    "rustfmt.toml",
    "deny.toml",
    ".config/nextest.toml",
    "pnpm-lock.yaml",
    "pnpm-workspace.yaml",
    "package.json",
    "packages/control-plane/package.json",
    "packages/ownmesh-schema/package.json",
}

# Workflow / planner changes force maximum scope.
WORKFLOW_PREFIXES = (".github/workflows/", "scripts/ci/")

# Security-sensitive boundaries (conservative; see docs/SECURITY_REVIEW_CHECKLIST.md).
# Any change under these paths sets security_boundary=true, which keeps
# security-fast required. Full negative/fault coverage stays in PR; deep
# full-history scans stay scheduled (see security.yml).
SECURITY_PREFIXES = (
    "crates/ownmesh-policy/",
    "crates/ownmesh-ipc/",
    "crates/ownmesh-identity/",
    "crates/ownmesh-broker/",
    "crates/ownmesh-fs/",
    "crates/ownmesh-update/",
    "crates/ownmeshd/",
    "crates/ownmesh-client/",
    "crates/ownmesh-notify/",
    "crates/ownmesh-net/",
    "packages/control-plane/src/oauth.ts",
    "packages/control-plane/src/owner-auth.ts",
    "packages/control-plane/src/mcp.ts",
    "packages/control-plane/src/device-room.ts",
    "packages/control-plane/src/store.ts",
    "packages/control-plane/src/auth-ui.ts",
    # Release signing trust root embedded by installers and self-update.
    "docs/release-keys/",
)

# Windows/macOS native boundaries needing affected link/run evidence.
WINDOWS_SENSITIVE = (
    "crates/ownmesh-ipc/",
    "crates/ownmesh-fs/",
    "crates/ownmesh-exec/",
    "crates/ownmesh-broker/",
    "crates/ownmesh-update/",
    "crates/ownmeshd/",
    "crates/ownmesh-notify/",
    "crates/ownmesh/src/commands/service/",
    "crates/ownmesh/src/commands/privileged",
    "crates/ownmesh-tui/",
    "scripts/tests/test_windows_service_lifecycle.py",
    "scripts/tests/test_installers.py",
    "installers/",
    "packaging/",
)

MACOS_SENSITIVE = (
    "crates/ownmesh-ipc/",
    "crates/ownmesh-fs/",
    "crates/ownmesh-exec/",
    "crates/ownmesh-broker/",
    "crates/ownmesh-update/",
    "crates/ownmeshd/",
    "crates/ownmesh-notify/",
    "crates/ownmesh/src/commands/service/",
    "crates/ownmesh/src/commands/privileged",
    "crates/ownmesh-tui/",
    "scripts/tests/test_macos_service_lifecycle.py",
    "installers/",
    "packaging/",
)

# TypeScript / schema ownership.
TS_PREFIXES = ("packages/", "scripts/tests/fixtures/workerd-core.ts")
SCHEMA_PREFIXES = ("spec-bundle/schemas/", "packages/ownmesh-schema/")

# Paths affecting cross-layer CLI / daemon / control-plane MCP protocol behavior
# that run the fast PR workerd loopback smoke (heavy E1/E2/E9 stays nightly).
WORKERD_SMOKE_PREFIXES = (
    "crates/ownmeshd/",
    "packages/control-plane/src/",
    "packages/ownmesh-schema/",
    "spec-bundle/",
    "scripts/tests/fixtures/workerd-core.ts",
    "scripts/tests/test_pr_workerd_smoke.py",
    "crates/ownmesh/src/auth/",
    "crates/ownmesh/src/commands/exec.rs",
    "crates/ownmesh/src/commands/mcp_client.rs",
    "crates/ownmesh/src/commands/mcp_v2_codec.rs",
    "crates/ownmesh/src/commands/session_cmd.rs",
    "crates/ownmesh/src/commands/transfer.rs",
    "crates/ownmesh/src/commands/cp_cmd.rs",
    "crates/ownmesh/src/commands/admin_flow.rs",
    "crates/ownmesh/src/commands/grants_cmd.rs",
    "crates/ownmesh/src/commands/lockdown.rs",
    "crates/ownmesh/src/commands/policy_cmd.rs",
    "crates/ownmesh/src/commands/approval.rs",
)

# Release trust graph ownership (CODEOWNERS / review automation / PR contract
# changes alter who gates releases, so they set release_policy=true).
RELEASE_PREFIXES = (
    ".github/workflows/",
    ".github/CODEOWNERS",
    ".github/pull_request_template.md",
    ".coderabbit.yaml",
    "CONTRIBUTING.md",
    "scripts/check_release_quality.py",
    "scripts/probe_machine_endpoints.py",
    "scripts/tests/run_release_quality_tests.py",
    "scripts/tests/test_installers.py",
    "scripts/tests/test_client_compatibility.py",
    "scripts/tests/test_integration_bundles.py",
    "scripts/tests/test_probe_classification.py",
    "scripts/render_distribution.py",
    "scripts/generate_release_evidence.py",
    "scripts/generate_sbom.py",
    "scripts/generate_third_party_notices.py",
    "scripts/verify_sbom.py",
    "integrations/",
    "installers/",
    "packaging/",
    "release/",
    "crates/ownmesh-update/src/trust.rs",
    "docs/adr/0001-release-signing-sbom-provenance.md",
    "docs/adr/0022-",
    "docs/ci-test-tiers.md",
    "docs/client-compatibility.md",
    "docs/DOD_1.0.md",
    "docs/RELEASE_NOTES_",
    "docs/deploy-cloudflare.md",
    "docs/release-keys/",
)

INSTALLER_PREFIXES = ("installers/", "packaging/", "scripts/tests/test_installers.py")


def parse_labels(raw: str | None) -> set[str]:
    """Parse comma-separated PR labels (4th argv). Case-insensitive."""
    if not raw:
        return set()
    return {part.strip().lower() for part in raw.split(",") if part.strip()}


def with_label_metadata(plan: dict, labels: set[str]) -> dict:
    """Attach label branching metadata. Heavy tiers stay deferred always."""
    plan["labels"] = sorted(labels)
    plan["hotfix"] = LABEL_HOTFIX in labels
    plan["do_not_merge"] = LABEL_DO_NOT_MERGE in labels
    # Machine-readable proof that heavy tiers (scale/e2e/security-deep/
    # strict-SBOM) are deferred to nightly/weekly/release and never PR gates.
    plan["heavy_deferred"] = True
    return plan


def sh(*args: str) -> str:
    out = subprocess.run(list(args), cwd=ROOT, capture_output=True, check=False)
    if out.returncode != 0:
        error = out.stderr[:500].decode("utf-8", errors="replace")
        raise RuntimeError(f"command failed: {' '.join(args)}: {error}")
    return os.fsdecode(out.stdout)


def diff_range(base: str, head: str, event: str) -> str:
    """Strict range for push (..) vs merge-base range for PR (...).

    Push must use two-dot `base..head` (exact before→after diff); PRs use
    three-dot `base...head` (merge-base to head). Using `...` for pushes
    under-reports on rewritten history (fail-open), so the event split is
    a security boundary.
    """
    if event in ("push", "merge_group"):
        return f"{base}..{head}"
    return f"{base}...{head}"


def changed_files(base: str, head: str, event: str = "pull_request") -> list[str]:
    """Fail-closed diff listing. Any git failure raises -> caller falls back to full."""
    # Report both sides of renames and preserve whitespace in path names.
    out = sh("git", "diff", "--name-only", "--no-renames", "-z", diff_range(base, head, event))
    return out.removesuffix("\0").split("\0") if out else []


def plan_from_files(files: list[str] | None, labels: set[str] | None = None) -> dict:
    """Pure planner core (unit-tested). None means unknown -> full."""
    # Normalize here too (defense in depth): callers normally pass
    # parse_labels() output (already lowercase), but direct callers/tests may
    # pass raw label casing like "Review-Ready".
    labels = {str(l).strip().lower() for l in (labels or set()) if str(l).strip()}
    # NOTE: review-ready handling lives canonically in plan_for_file_set
    # (single aggregation point). None/empty already fall back to full below,
    # and docs-only with review-ready is forced full there, so no early
    # return is needed here (avoids duplicated label branches).
    if files is None:
        return with_label_metadata(full_plan("unknown file list", labels), labels)
    if not files:
        # Empty diff is suspicious (diff silently empty, merge with no file
        # changes). Fail-closed to full rather than allowing all skips.
        return with_label_metadata(full_plan("empty file list", labels), labels)
    return plan_for_file_set(files, labels)


def path_gates(path: str) -> set[str]:
    gates = {
        gate
        for gate, prefixes in (
            ("rust", ("crates/",)),
            ("rust_platform_windows", WINDOWS_SENSITIVE),
            ("rust_platform_macos", MACOS_SENSITIVE),
            ("typescript", TS_PREFIXES),
            ("schemas", SCHEMA_PREFIXES),
            ("security_boundary", SECURITY_PREFIXES),
            ("release_policy", RELEASE_PREFIXES),
            ("installers", INSTALLER_PREFIXES),
            ("workerd_smoke", WORKERD_SMOKE_PREFIXES),
            ("workflows", (".github/",)),
        )
        if path.startswith(prefixes)
    }
    # Protocol/catalog/fixture changes in owned paths reach both implementations.
    if "schemas" in gates or path.startswith("spec-bundle/") or (
        gates and any(hint in path for hint in ("protocol", "catalog", "fixture"))
    ):
        gates.update(("rust", "typescript"))
    if "rust" in gates:
        gates.update(("rust_platform_windows", "rust_platform_macos", "security_boundary"))
    return gates


def plan_for_file_set(files: list[str], labels: set[str] | None = None) -> dict:
    # Canonical review-ready branch (single aggregation point; see
    # plan_from_files note). Normalized for case/whitespace robustness.
    labels = {str(l).strip().lower() for l in (labels or set()) if str(l).strip()}
    # review-ready forces full regardless of paths (heavier pre-merge signal).
    if LABEL_REVIEW_READY in labels:
        return with_label_metadata(full_plan("label review-ready (full)", labels), labels)
    if any(f.startswith(WORKFLOW_PREFIXES) for f in files):
        return with_label_metadata(full_plan("workflow/planner change", labels), labels)
    if ROOT_FULL_FILES.intersection(files) or any(f.endswith("/Cargo.toml") for f in files):
        return with_label_metadata(full_plan("root/member lock, manifest, or toolchain change", labels), labels)
    selected: set[str] = set()
    docs_only = True
    for path in files:
        gates = path_gates(path)
        is_doc = "release_policy" not in gates and (
            path.endswith(".md") or path.startswith(("docs/", "assets/")) or path == "NOTICE"
        )
        if not gates and not is_doc:
            return with_label_metadata(full_plan("unknown path (fail-closed)", labels), labels)
        docs_only = docs_only and is_doc
        selected.update(gates)
    if docs_only:
        selected.clear()
    return with_label_metadata({
        "schema_version": SCHEMA_VERSION,
        "full": False,
        "docs_only": docs_only,
        "rust": "rust" in selected,
        "rust_platform_windows": "rust_platform_windows" in selected,
        "rust_platform_macos": "rust_platform_macos" in selected,
        "typescript": "typescript" in selected,
        "schemas": "schemas" in selected,
        "security_boundary": "security_boundary" in selected,
        "release_policy": "release_policy" in selected,
        "installers": "installers" in selected,
        "workerd_smoke": "workerd_smoke" in selected,
        "workflows": "workflows" in selected,
        "reason": "docs-only" if docs_only else "path-filtered",
    }, labels)


def full_plan(reason: str, labels: set[str] | None = None) -> dict:
    # NOTE: labels are attached by with_label_metadata at call sites; full_plan
    # itself stays label-agnostic so unit tests calling full_plan("x") keep the
    # tier booleans stable. Callers wrap with with_label_metadata.
    return {
        "schema_version": SCHEMA_VERSION,
        "full": True,
        "docs_only": False,
        "rust": True,
        "rust_platform_windows": True,
        "rust_platform_macos": True,
        "typescript": True,
        "schemas": True,
        "security_boundary": True,
        "release_policy": True,
        "installers": True,
        "workerd_smoke": True,
        "workflows": True,
        "reason": reason,
    }


def main() -> int:
    event = sys.argv[1] if len(sys.argv) > 1 else "push"
    base = sys.argv[2] if len(sys.argv) > 2 else ""
    head = sys.argv[3] if len(sys.argv) > 3 else "HEAD"
    # 4th argv: comma-separated PR labels (empty on push/dispatch).
    labels = parse_labels(sys.argv[4] if len(sys.argv) > 4 else "")
    try:
        if event == "workflow_dispatch":
            plan = with_label_metadata(full_plan("workflow_dispatch", labels), labels)
        elif event in ("pull_request", "push", "merge_group"):
            if not base or base.startswith("0000000"):
                plan = with_label_metadata(full_plan(f"{event} without base SHA", labels), labels)
            else:
                try:
                    files = changed_files(base, head, event)
                except Exception as exc:  # fail-closed
                    plan = with_label_metadata(full_plan(f"diff failed: {exc}", labels), labels)
                else:
                    plan = plan_from_files(files, labels)
                    plan["base"] = base
                    plan["head"] = head
        else:
            plan = with_label_metadata(full_plan(f"unknown event {event}", labels), labels)
    except Exception as exc:  # never emit an empty plan
        # hotfix branch point: no time-based (e.g. 3h) gates exist today, so
        # hotfix only records hotfix:true for future exemption use. The plan
        # itself stays fail-closed; exemptions (if any) live in the aggregator.
        plan = with_label_metadata(full_plan(f"planner error: {exc}", labels), labels)
    json.dump(plan, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
