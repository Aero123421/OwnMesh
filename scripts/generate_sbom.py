#!/usr/bin/env python3
"""Generate CycloneDX inventories from locked Cargo and installed pnpm metadata."""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import tomllib
from pathlib import Path
from urllib.parse import quote

from verify_sbom import validate

ROOT = Path(__file__).resolve().parents[1]
CONTROL_PLANE = "packages/control-plane"
CARGO_REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
SRI_ALGORITHMS = {"sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512"}


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def command_json(*args: str) -> dict | list:
    return json.loads(subprocess.check_output(args, cwd=ROOT, encoding="utf-8"))


def component(kind: str, name: str, version: str, *, license_expression: str | None,
              component_type: str = "library") -> dict:
    purl = f"pkg:{kind}/{quote(name, safe='/')}@{quote(version, safe='')}"
    result = {"type": component_type, "name": name, "version": version,
              "bom-ref": purl, "purl": purl}
    if license_expression:
        result["licenses"] = [{"expression": license_expression.strip()}]
    return result


def bom(root: dict, components: list[dict], edges: dict[str, set[str]]) -> dict:
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": root},
        "components": sorted(components, key=lambda item: item["bom-ref"]),
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(dependencies)}
            for ref, dependencies in sorted(edges.items())
        ],
    }


def cargo_inventory(metadata: dict, lock: dict, workspace: dict) -> dict:
    locked = {(pkg["name"], pkg["version"], pkg.get("source")): pkg for pkg in lock["package"]}
    members = set(metadata["workspace_members"])
    components = {}
    for pkg in metadata["packages"]:
        source = pkg["source"]
        entry = locked[pkg["name"], pkg["version"], source]
        # Older Cargo manifests use a slash for a choice of licenses.
        expression = pkg["license"].replace("/", " OR ") if pkg["license"] else None
        item = component("cargo", pkg["name"], pkg["version"], license_expression=expression)
        if not expression and pkg["license_file"]:
            content = (Path(pkg["manifest_path"]).parent / pkg["license_file"]).read_bytes()
            if not content:
                raise ValueError(f"empty license file for {pkg['name']}")
            item["licenses"] = [{"license": {"name": "Declared license file", "text": {
                "contentType": "text/plain",
                "encoding": "base64",
                "content": base64.b64encode(content).decode("ascii"),
            }}}]
        if source == CARGO_REGISTRY:
            item["hashes"] = [{"alg": "SHA-256", "content": entry["checksum"]}]
        elif pkg["id"] not in members or source is not None:
            raise ValueError(f"unsupported Cargo source for {pkg['name']}")
        components[pkg["id"]] = item

    refs = {pkg_id: item["bom-ref"] for pkg_id, item in components.items()}
    edges = {
        refs[node["id"]]: {refs[dependency] for dependency in node["dependencies"]}
        for node in metadata["resolve"]["nodes"]
    }
    root = {
        "type": "application",
        "name": "OwnMesh Rust workspace",
        "version": workspace["version"],
        "bom-ref": "ownmesh-rust-workspace",
        "licenses": [{"expression": workspace["license"]}],
    }
    edges[root["bom-ref"]] = {refs[member] for member in members}
    return bom(root, list(components.values()), edges)


def integrity_hashes(integrity: str) -> list[dict]:
    hashes = []
    for token in integrity.split():
        algorithm, _, encoded = token.partition("-")
        digest = base64.b64decode(encoded, validate=True).hex()
        hashes.append({"alg": SRI_ALGORITHMS[algorithm], "content": digest})
    if not hashes:
        raise ValueError("empty pnpm lockfile integrity")
    return hashes


def pnpm_inventory(project: dict, lock: dict, skipped: set[str]) -> dict:
    if lock["lockfileVersion"] != "9.0":
        raise ValueError("unsupported pnpm lockfile version")
    components: dict[str, dict] = {}
    edges: dict[str, set[str]] = {}

    def visit(node: dict, *, root: bool = False) -> str | None:
        manifest_path = Path(node["path"]) / "package.json"
        name = node["name"] if root else node["from"]
        version = node["version"]
        lock_key = f"{name}@{version}"
        if not root and lock_key in skipped and not manifest_path.is_file():
            return None
        manifest = read_json(manifest_path)
        if (manifest["name"], manifest["version"]) != (name, version):
            raise ValueError(f"installed manifest differs from pnpm listing for {lock_key}")
        item = component("npm", name, version, license_expression=manifest["license"],
                         component_type="application" if root else "library")
        if not item.get("licenses"):
            raise ValueError(f"missing license for {lock_key}")
        if not root:
            item["hashes"] = integrity_hashes(lock["packages"][lock_key]["resolution"]["integrity"])
        ref = item["bom-ref"]
        components[ref] = item
        dependencies = edges.setdefault(ref, set())
        for category in ("dependencies", "devDependencies", "optionalDependencies"):
            for child in node.get(category, {}).values():
                dependency = visit(child)
                if dependency is not None:
                    dependencies.add(dependency)
        return ref

    root_ref = visit(project, root=True)
    return bom(components.pop(root_ref), list(components.values()), edges)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    # PyYAML is needed only when reading pnpm's lockfile and installation record.
    import yaml

    cargo = cargo_inventory(
        command_json("cargo", "metadata", "--locked", "--format-version", "1"),
        tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8")),
        tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"],
    )
    projects = command_json("pnpm", "--filter", "@ownmesh/control-plane", "list",
                            "--depth", "Infinity", "--json")
    if len(projects) != 1 or Path(projects[0]["path"]).resolve() != ROOT / CONTROL_PLANE:
        raise ValueError("expected exactly one installed control-plane project")
    modules = yaml.safe_load((ROOT / "node_modules/.modules.yaml").read_text(encoding="utf-8"))
    node = pnpm_inventory(
        projects[0],
        yaml.safe_load((ROOT / "pnpm-lock.yaml").read_text(encoding="utf-8")),
        set(modules.get("skipped") or ()),
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, inventory in (("rust", cargo), ("control-plane", node)):
        validate(inventory)
        output = args.output_dir / f"sbom-{name}.cdx.json"
        output.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
