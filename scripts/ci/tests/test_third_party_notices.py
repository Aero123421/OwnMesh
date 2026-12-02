"""Tests for deterministic THIRD_PARTY_NOTICES.txt generation."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from generate_third_party_notices import render_third_party_notices, runtime_external_packages


class ThirdPartyNoticesTests(unittest.TestCase):
    def test_excludes_workspace_and_dev_only_deps_and_embeds_upstream_license_texts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runtime_dir = root / "serde"
            runtime_dir.mkdir()
            (runtime_dir / "LICENSE-MIT").write_text("MIT Copyright Example", encoding="utf-8")
            (runtime_dir / "NOTICE").write_text("Serde Notice Text", encoding="utf-8")
            dev_dir = root / "fake-dev-crate"
            dev_dir.mkdir()
            (dev_dir / "LICENSE").write_text("Dev Only License", encoding="utf-8")

            metadata = {
                "workspace_members": ["ws#ownmesh@2.0.3"],
                "packages": [
                    {
                        "id": "ws#ownmesh@2.0.3",
                        "name": "ownmesh",
                        "version": "2.0.3",
                        "license": "Apache-2.0",
                        "manifest_path": str(root / "Cargo.toml"),
                    },
                    {
                        "id": "reg#serde@1.0.210",
                        "name": "serde",
                        "version": "1.0.210",
                        "license": "MIT/Apache-2.0",
                        "repository": "https://github.com/serde-rs/serde",
                        "manifest_path": str(runtime_dir / "Cargo.toml"),
                    },
                    {
                        "id": "reg#fake-dev-crate@0.1.0",
                        "name": "fake-dev-crate",
                        "version": "0.1.0",
                        "license": "MIT",
                        "manifest_path": str(dev_dir / "Cargo.toml"),
                    },
                ],
                "resolve": {
                    "nodes": [
                        {
                            "id": "ws#ownmesh@2.0.3",
                            "deps": [
                                {"pkg": "reg#serde@1.0.210", "dep_kinds": [{"kind": None}]},
                                {"pkg": "reg#fake-dev-crate@0.1.0", "dep_kinds": [{"kind": "dev"}]},
                            ],
                        },
                        {"id": "reg#serde@1.0.210", "deps": []},
                        {"id": "reg#fake-dev-crate@0.1.0", "deps": []},
                    ]
                },
            }

            pkgs = runtime_external_packages(metadata)
            self.assertEqual([p["name"] for p in pkgs], ["serde"])

            rendered = render_third_party_notices(metadata)
            self.assertIn("serde 1.0.210 — MIT OR Apache-2.0", rendered)
            self.assertIn("MIT Copyright Example", rendered)
            self.assertIn("Serde Notice Text", rendered)
            self.assertNotIn("fake-dev-crate", rendered)
            self.assertNotIn(str(root), rendered)

    def test_preserves_license_file_path_and_normalizes_crlf_to_lf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            crate_dir = root / "custom-crate"
            (crate_dir / "docs").mkdir(parents=True)
            (crate_dir / "docs" / "LICENSE").write_bytes(b"Line 1\r\nLine 2\r\n")
            metadata = {
                "workspace_members": ["ws#ownmesh@2.0.3"],
                "packages": [
                    {
                        "id": "ws#ownmesh@2.0.3",
                        "name": "ownmesh",
                        "version": "2.0.3",
                        "license": "Apache-2.0",
                        "manifest_path": str(root / "Cargo.toml"),
                    },
                    {
                        "id": "reg#custom-crate@0.2.0",
                        "name": "custom-crate",
                        "version": "0.2.0",
                        "license": None,
                        "license_file": "docs/LICENSE",
                        "manifest_path": str(crate_dir / "Cargo.toml"),
                    },
                ],
                "resolve": {
                    "nodes": [
                        {
                            "id": "ws#ownmesh@2.0.3",
                            "deps": [{"pkg": "reg#custom-crate@0.2.0", "dep_kinds": [{"kind": None}]}],
                        },
                        {"id": "reg#custom-crate@0.2.0", "deps": []},
                    ]
                },
            }

            rendered = render_third_party_notices(metadata)
            self.assertIn("File: docs/LICENSE", rendered)
            self.assertNotIn("docs OR LICENSE", rendered)
            self.assertIn("--- docs/LICENSE ---\nLine 1\nLine 2", rendered)
            self.assertNotIn("\r", rendered)


if __name__ == "__main__":
    unittest.main()
