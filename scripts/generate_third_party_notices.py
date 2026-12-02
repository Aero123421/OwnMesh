#!/usr/bin/env python3
"""Generate deterministic THIRD_PARTY_NOTICES.txt from locked Cargo runtime dependencies."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_NOTICE_FILE_BYTES = 64 * 1024
LICENSE_FILE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE")


def runtime_external_packages(metadata: dict) -> list[dict]:
    """Return sorted external crates reachable from workspace members via non-dev deps."""
    packages_by_id = {pkg["id"]: pkg for pkg in metadata["packages"]}
    nodes_by_id = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    workspace_members = set(metadata["workspace_members"])

    visited: set[str] = set()
    stack = list(workspace_members)
    while stack:
        pkg_id = stack.pop()
        if pkg_id in visited:
            continue
        visited.add(pkg_id)
        node = nodes_by_id.get(pkg_id)
        if not node:
            continue
        deps = node.get("deps")
        if isinstance(deps, list):
            for dep in deps:
                kinds = dep.get("dep_kinds") or []
                # Keep normal (kind is None) and build deps; skip dev-only deps.
                if not kinds or any(k.get("kind") != "dev" for k in kinds):
                    stack.append(dep["pkg"])
        else:
            for dep_id in node.get("dependencies") or []:
                stack.append(dep_id)

    external = [
        packages_by_id[pkg_id]
        for pkg_id in visited
        if pkg_id not in workspace_members and pkg_id in packages_by_id
    ]
    external.sort(key=lambda p: (str(p["name"]).lower(), str(p["name"]), str(p["version"])))
    return external


def format_license_label(pkg: dict) -> str:
    """Format SPDX expression cleanly without mangling license_file paths."""
    spdx = pkg.get("license")
    if isinstance(spdx, str) and spdx.strip():
        return spdx.strip().replace("/", " OR ")
    license_file = pkg.get("license_file")
    if isinstance(license_file, str) and license_file.strip():
        return f"File: {license_file.strip()}"
    return "SEE UPSTREAM"


def _read_notice_text(path: Path) -> str:
    raw = path.read_bytes()[:MAX_NOTICE_FILE_BYTES]
    return raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n").strip()


def collect_crate_notice_texts(
    manifest_path: str | None,
    license_file: str | None = None,
) -> list[tuple[str, str]]:
    """Read upstream LICENSE/NOTICE files from the crate's unpacked source dir if present."""
    if not manifest_path:
        return []
    crate_dir = Path(manifest_path).parent
    if not crate_dir.is_dir():
        return []
    crate_root = crate_dir.resolve()
    found: list[tuple[str, str]] = []
    seen_paths: set[Path] = set()
    for child in sorted(crate_dir.iterdir(), key=lambda p: p.name.lower()):
        if child.is_symlink() or not child.is_file():
            continue
        upper = child.name.upper()
        if any(upper == prefix or upper.startswith(f"{prefix}.") or upper.startswith(f"{prefix}-") or upper.startswith(f"{prefix}_")
               for prefix in LICENSE_FILE_PREFIXES):
            resolved = child.resolve()
            if resolved in seen_paths:
                continue
            text = _read_notice_text(child)
            if text:
                seen_paths.add(resolved)
                found.append((child.name, text))
    if isinstance(license_file, str) and license_file.strip():
        candidate = crate_dir / license_file.strip()
        if not candidate.is_symlink() and candidate.is_file():
            resolved = candidate.resolve()
            if resolved.is_relative_to(crate_root) and resolved not in seen_paths:
                text = _read_notice_text(candidate)
                if text:
                    rel_label = resolved.relative_to(crate_root).as_posix()
                    found.append((rel_label, text))
    return found


def render_third_party_notices(metadata: dict, *, include_texts: bool = True) -> str:
    """Render deterministic THIRD_PARTY_NOTICES.txt content from cargo metadata."""
    packages = runtime_external_packages(metadata)
    lines: list[str] = [
        "OwnMesh Third-Party Software Notices",
        "====================================",
        "",
        "This distribution of OwnMesh incorporates third-party open-source components",
        "resolved from the locked Cargo dependency graph (runtime and build dependencies;",
        "dev-only test dependencies excluded).",
        "",
        f"Total third-party Rust crates: {len(packages)}",
        "",
        "Component Summary",
        "-----------------",
    ]
    for pkg in packages:
        lic = format_license_label(pkg)
        repo = pkg.get("repository") or ""
        suffix = f" ({repo})" if repo else ""
        lines.append(f"- {pkg['name']} {pkg['version']} — {lic}{suffix}")

    if include_texts:
        lines.extend(["", "License and Notice Texts", "------------------------"])
        for pkg in packages:
            lic = format_license_label(pkg)
            lines.extend([
                "",
                "=" * 72,
                f"Package: {pkg['name']} {pkg['version']}",
                f"License: {lic}",
            ])
            if pkg.get("repository"):
                lines.append(f"Repository: {pkg['repository']}")
            texts = collect_crate_notice_texts(pkg.get("manifest_path"), pkg.get("license_file"))
            if texts:
                for filename, text in texts:
                    lines.extend(["", f"--- {filename} ---", text])
            else:
                lines.append("(License text declared via SPDX expression; upstream source archive unavailable locally.)")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="Output file path (e.g. THIRD_PARTY_NOTICES.txt)")
    parser.add_argument("--no-texts", action="store_true", help="Emit component summary only")
    args = parser.parse_args()

    raw = subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=ROOT,
        encoding="utf-8",
    )
    metadata = json.loads(raw)
    content = render_third_party_notices(metadata, include_texts=not args.no_texts)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
