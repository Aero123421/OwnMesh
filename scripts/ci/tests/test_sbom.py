"""Tests for SBOM inputs, checksums, and the publish gate."""

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from generate_sbom import CARGO_REGISTRY, bom, cargo_inventory, component, pnpm_inventory
from verify_sbom import validate


class GeneratorTests(unittest.TestCase):
    def test_cargo_uses_resolved_versions_licenses_and_locked_archive_hashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            license_file = root / "LICENSE"
            license_file.write_text("Example custom terms", encoding="utf-8")
            member = {
                "id": "path+file:///home/runner/work/ownmesh#workspace-crate@2.0.1",
                "name": "workspace-crate",
                "version": "2.0.1",
                "source": None,
                "license": None,
                "license_file": "LICENSE",
                "manifest_path": str(root / "Cargo.toml"),
            }
            dependency = {
                "id": "registry:dep@3.2.1",
                "name": "dep",
                "version": "3.2.1",
                "source": CARGO_REGISTRY,
                "license": "MIT/Apache-2.0",
                "license_file": None,
            }
            metadata = {
                "workspace_members": [member["id"]],
                "packages": [member, dependency],
                "resolve": {"nodes": [
                    {"id": member["id"], "dependencies": [dependency["id"]]},
                    {"id": dependency["id"], "dependencies": []},
                ]},
            }
            lock = {"package": [member, {**dependency, "checksum": "12" * 32}]}
            document = cargo_inventory(metadata, lock, {"version": "2.0.1", "license": "Apache-2.0"})

        self.assertEqual(validate(document), (2, 2))
        dep, workspace = document["components"]
        self.assertEqual(workspace["version"], "2.0.1")
        declared_license = workspace["licenses"][0]["license"]
        self.assertEqual(base64.b64decode(declared_license["text"]["content"]), b"Example custom terms")
        self.assertNotIn("hashes", workspace)
        self.assertEqual(dep["licenses"], [{"expression": "MIT OR Apache-2.0"}])
        self.assertEqual(dep["hashes"], [{"alg": "SHA-256", "content": "12" * 32}])
        self.assertIn({"ref": workspace["bom-ref"], "dependsOn": [dep["bom-ref"]]},
                      document["dependencies"])

    def test_pnpm_uses_installed_metadata_and_decodes_locked_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            project_path = Path(directory)
            dep_path = project_path / "node_modules" / "dependency"
            dep_path.mkdir(parents=True)
            project = {"name": "@ownmesh/control-plane", "version": "2.0.1", "path": str(project_path)}
            (project_path / "package.json").write_text(
                json.dumps({**project, "license": "Apache-2.0"}), encoding="utf-8",
            )
            dep = {"from": "dependency", "version": "1.2.3", "path": str(dep_path)}
            (dep_path / "package.json").write_text(
                json.dumps({"name": "dependency", "version": "1.2.3", "license": "MIT"}),
                encoding="utf-8",
            )
            project["dependencies"] = {
                "dependency": dep,
                "platform-package": {"from": "platform-package", "version": "4.0.0",
                                     "path": str(dep_path.with_name("platform-package"))},
            }
            digest = bytes(range(64))
            integrity = "sha512-" + base64.b64encode(digest).decode("ascii")
            lock = {"lockfileVersion": "9.0", "packages": {
                "dependency@1.2.3": {"resolution": {"integrity": integrity}},
            }}
            document = pnpm_inventory(project, lock, {"platform-package@4.0.0"})
            with self.assertRaises(FileNotFoundError):
                pnpm_inventory(project, lock, set())

        self.assertEqual(validate(document), (1, 1))
        self.assertEqual(document["metadata"]["component"]["version"], "2.0.1")
        dependency, = document["components"]
        self.assertEqual(dependency["licenses"], [{"expression": "MIT"}])
        self.assertEqual(dependency["hashes"], [{"alg": "SHA-512", "content": digest.hex()}])


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        root = component("cargo", "app", "2.0.1", license_expression="Apache-2.0")
        components = [
            component("cargo", f"dep-{index}", "1.0.0", license_expression="MIT")
            for index in range(6)
        ]
        self.document = bom(root, components, {})

    def test_empty_components_fail(self):
        self.document["components"] = []
        with self.assertRaisesRegex(ValueError, "empty SBOM"):
            validate(self.document)

    def test_blank_component_version_fails(self):
        self.document["components"][0]["version"] = " "
        with self.assertRaisesRegex(ValueError, "missing version"):
            validate(self.document)

    def test_license_coverage_must_exceed_80_percent(self):
        del self.document["components"][0]["licenses"]
        self.assertEqual(validate(self.document), (5, 6))
        self.document["components"].pop()
        with self.assertRaisesRegex(ValueError, "license coverage must exceed 80%"):
            validate(self.document)

    def test_invalid_component_type_enum_fails(self):
        self.document["components"][0]["type"] = "libary"
        with self.assertRaisesRegex(ValueError, "invalid component type"):
            validate(self.document)

    def test_non_list_depends_on_fails(self):
        root_ref = self.document["metadata"]["component"]["bom-ref"]
        dep_ref = self.document["components"][0]["bom-ref"]
        self.document["dependencies"] = [{"ref": root_ref, "dependsOn": dep_ref}]
        with self.assertRaisesRegex(ValueError, "dependsOn must be a list"):
            validate(self.document)

    def test_dangling_dependency_ref_fails(self):
        root_ref = self.document["metadata"]["component"]["bom-ref"]
        self.document["dependencies"] = [{"ref": root_ref, "dependsOn": ["pkg:cargo/missing@9.9.9"]}]
        with self.assertRaisesRegex(ValueError, "dangling dependsOn ref"):
            validate(self.document)
        self.document["dependencies"] = [{"ref": "pkg:cargo/ghost@0.0.1", "dependsOn": []}]
        with self.assertRaisesRegex(ValueError, "dangling dependency ref"):
            validate(self.document)

    def test_nested_metadata_component_child_missing_version_fails(self):
        self.document["metadata"]["component"]["components"] = [
            {"type": "library", "name": "nested-child", "version": "", "bom-ref": "nested-1"},
        ]
        with self.assertRaisesRegex(ValueError, "missing version"):
            validate(self.document)

    def test_duplicate_bom_ref_fails(self):
        dup = dict(self.document["components"][0])
        self.document["components"].append(dup)
        with self.assertRaisesRegex(ValueError, "duplicate bom-ref"):
            validate(self.document)

    def test_digest_lengths_and_hex_are_checked(self):
        for algorithm, content in (("SHA-256", "a" * 64), ("SHA-384", "a" * 96),
                                   ("SHA-512", "a" * 128)):
            with self.subTest(algorithm=algorithm):
                self.document["components"][0]["hashes"] = [{"alg": algorithm, "content": content}]
                self.assertEqual(validate(self.document), (6, 6))
                for malformed in (content[:-2], "g" + content[1:]):
                    self.document["components"][0]["hashes"][0]["content"] = malformed
                    with self.assertRaisesRegex(ValueError, "invalid .* hash"):
                        validate(self.document)
        self.document["components"][0]["hashes"] = [{"alg": "SHA-384", "content": "a" * 64}]
        with self.assertRaisesRegex(ValueError, "invalid SHA-384 hash"):
            validate(self.document)

    def test_runner_paths_fail_in_nested_strings(self):
        for path in ("/home/runner/work/ownmesh/file", "file:///Users/runner/file"):
            with self.subTest(path=path):
                self.document["metadata"]["properties"] = [{"name": "example", "value": path}]
                with self.assertRaisesRegex(ValueError, "absolute runner path"):
                    validate(self.document)


if __name__ == "__main__":
    unittest.main()
