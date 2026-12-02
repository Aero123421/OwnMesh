#!/usr/bin/env python3
"""Require versioned, licensed CycloneDX components and well-formed checksums."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

DIGEST_LENGTHS = {"SHA-256": 64, "SHA-384": 96, "SHA-512": 128}
RUNNER_PATH = re.compile(r"/(?:home/runner|Users|tmp|github/workspace)/|(?<![\w])[a-z]:[\\/]",
                         flags=re.IGNORECASE)
VALID_COMPONENT_TYPES = frozenset({
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
})


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def nonempty(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def verify_paths_and_hashes(value: object) -> None:
    if isinstance(value, str):
        require(not RUNNER_PATH.search(value), "absolute runner path in SBOM")
    elif isinstance(value, list):
        for item in value:
            verify_paths_and_hashes(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            verify_paths_and_hashes(key)
            if key == "hashes":
                require(isinstance(item, list) and bool(item), "expected a non-empty hash list")
                for digest in item:
                    require(isinstance(digest, dict), "expected a hash object")
                    algorithm = digest.get("alg")
                    content = digest.get("content")
                    length = DIGEST_LENGTHS.get(algorithm) if isinstance(algorithm, str) else None
                    require(length is not None and isinstance(content, str)
                            and re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", content) is not None,
                            f"invalid {algorithm} hash")
            verify_paths_and_hashes(item)


def verify_component(item: object, known_refs: set[str] | None = None) -> bool:
    require(isinstance(item, dict), "expected a component object")
    for field in ("name", "type", "version"):
        require(nonempty(item.get(field)), f"missing {field} for component {item.get('name')!r}")
    require(
        item["type"] in VALID_COMPONENT_TYPES,
        f"invalid component type {item['type']!r} for component {item.get('name')!r}",
    )
    if "bom-ref" in item:
        ref = item["bom-ref"]
        require(nonempty(ref), f"empty bom-ref for component {item.get('name')!r}")
        if known_refs is not None:
            require(ref not in known_refs, f"duplicate bom-ref {ref!r}")
            known_refs.add(ref)
    if "licenses" not in item:
        return False
    licenses = item["licenses"]
    require(isinstance(licenses, list) and bool(licenses), "expected a non-empty license list")
    for entry in licenses:
        require(isinstance(entry, dict), "expected a license object")
        license_object = entry.get("license")
        require(nonempty(entry.get("expression")) or (
            isinstance(license_object, dict)
            and (nonempty(license_object.get("id")) or nonempty(license_object.get("name")))
        ), f"invalid license for component {item['name']!r}")
    return True


def component_license_status(components: list, known_refs: set[str]) -> list[bool]:
    statuses = []
    for item in components:
        statuses.append(verify_component(item, known_refs))
        if "components" in item:
            children = item["components"]
            require(isinstance(children, list), "expected a nested component list")
            statuses.extend(component_license_status(children, known_refs))
    return statuses


def verify_dependencies(dependencies: object, known_refs: set[str]) -> None:
    require(isinstance(dependencies, list), "expected a dependencies list")
    seen_refs: set[str] = set()
    for entry in dependencies:
        require(isinstance(entry, dict), "expected a dependency entry object")
        ref = entry.get("ref")
        require(nonempty(ref), "missing dependency ref")
        require(ref in known_refs, f"dangling dependency ref {ref!r}")
        require(ref not in seen_refs, f"duplicate dependency ref {ref!r}")
        seen_refs.add(ref)
        if "dependsOn" in entry:
            depends_on = entry["dependsOn"]
            require(isinstance(depends_on, list), f"dependsOn must be a list for {ref!r}")
            for dep in depends_on:
                require(nonempty(dep), f"invalid dependsOn entry for {ref!r}")
                require(dep in known_refs, f"dangling dependsOn ref {dep!r} from {ref!r}")


def validate(document: object) -> tuple[int, int]:
    require(isinstance(document, dict) and document.get("bomFormat") == "CycloneDX",
            "expected a CycloneDX document")
    require(document.get("specVersion") in ("1.5", "1.6"), "unsupported CycloneDX specVersion")
    require(type(document.get("version")) is int and document["version"] > 0, "invalid BOM version")
    verify_paths_and_hashes(document)
    metadata = document.get("metadata")
    require(isinstance(metadata, dict), "missing SBOM metadata")
    known_refs: set[str] = set()
    root_component = metadata.get("component")
    verify_component(root_component, known_refs)
    if isinstance(root_component, dict) and "components" in root_component:
        root_children = root_component["components"]
        require(isinstance(root_children, list), "expected a nested metadata component list")
        component_license_status(root_children, known_refs)
    components = document.get("components")
    require(isinstance(components, list) and bool(components), "empty SBOM component list")
    statuses = component_license_status(components, known_refs)
    if "dependencies" in document:
        verify_dependencies(document["dependencies"], known_refs)
    licensed, total = sum(statuses), len(statuses)
    require(5 * licensed > 4 * total, f"license coverage must exceed 80% ({licensed}/{total})")
    return licensed, total


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sboms", nargs="+", type=Path)
    args = parser.parse_args()
    for path in args.sboms:
        try:
            licensed, total = validate(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, OSError) as error:
            print(f"{path}: {error}", file=sys.stderr)
            return 1
        print(f"{path}: validated {total} components, {licensed}/{total} licensed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
