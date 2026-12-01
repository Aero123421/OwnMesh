"""Unit tests for the anti-slop LOC and #[allow(] ratchet gate (Issues #382 / #383)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import anti_slop


class AntiSlopTests(unittest.TestCase):
    def test_is_test_file_classification(self):
        self.assertTrue(anti_slop.is_test_file("crates/ownmeshd/tests/lease_expiry.rs"))
        self.assertTrue(anti_slop.is_test_file("crates/ownmesh/src/auth/tests/mod.rs"))
        self.assertTrue(anti_slop.is_test_file("crates/ownmesh/src/foo_test.rs"))
        self.assertTrue(anti_slop.is_test_file("packages/control-plane/src/mcp.test.ts"))
        self.assertTrue(anti_slop.is_test_file("packages/control-plane/src/mcp.spec.ts"))
        self.assertFalse(anti_slop.is_test_file("crates/ownmesh-fs/src/lib.rs"))
        self.assertFalse(anti_slop.is_test_file("packages/control-plane/src/mcp.ts"))

    def test_count_rust_allows(self):
        sample = "#![allow(dead_code)]\n#[allow(clippy::too_many_lines)]\n// allow(foo)\n"
        self.assertEqual(anti_slop.count_rust_allows(sample), 2)

    def test_excludes_build_and_vendor_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates/a/src").mkdir(parents=True)
            (root / "crates/a/src/lib.rs").write_text("fn ok() {}\n", encoding="utf-8")
            (root / "crates/a/target").mkdir(parents=True)
            (root / "crates/a/target/gen.rs").write_text("x\n" * 900, encoding="utf-8")
            (root / "packages/p/node_modules/pkg").mkdir(parents=True)
            (root / "packages/p/node_modules/pkg/index.ts").write_text("x\n" * 900, encoding="utf-8")
            (root / "packages/p/dist").mkdir(parents=True)
            (root / "packages/p/dist/out.ts").write_text("x\n" * 900, encoding="utf-8")

            scan = anti_slop.scan_repo(root)
            self.assertEqual(list(scan["files"].keys()), ["crates/a/src/lib.rs"])

    def test_new_oversized_file_and_ratchet_regression_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "crates/a/src").mkdir(parents=True)
            legacy = root / "crates/a/src/legacy.rs"
            legacy.write_text("fn a() {}\n" * 650, encoding="utf-8")
            ratchet_path = root / "ratchet.json"

            # Baseline generation passes.
            self.assertEqual(
                anti_slop.main(["--root", str(root), "--ratchet", str(ratchet_path), "--update-ratchet"]),
                0,
            )
            self.assertEqual(
                anti_slop.main(["--root", str(root), "--ratchet", str(ratchet_path)]),
                0,
            )

            # Growing a ratcheted file fails.
            legacy.write_text("fn a() {}\n" * 651, encoding="utf-8")
            self.assertEqual(
                anti_slop.main(["--root", str(root), "--ratchet", str(ratchet_path)]),
                1,
            )

            # Shrinking back passes.
            legacy.write_text("fn a() {}\n" * 640, encoding="utf-8")
            self.assertEqual(
                anti_slop.main(["--root", str(root), "--ratchet", str(ratchet_path)]),
                0,
            )

            # Adding a new file above 600 LOC fails.
            (root / "crates/a/src/new_big.rs").write_text("fn b() {}\n" * 601, encoding="utf-8")
            self.assertEqual(
                anti_slop.main(["--root", str(root), "--ratchet", str(ratchet_path)]),
                1,
            )
            (root / "crates/a/src/new_big.rs").unlink()

            # Adding a new #[allow(] fails.
            legacy.write_text("#[allow(dead_code)]\n" + "fn a() {}\n" * 639, encoding="utf-8")
            self.assertEqual(
                anti_slop.main(["--root", str(root), "--ratchet", str(ratchet_path)]),
                1,
            )

    def test_repo_ratchet_is_valid_and_passes(self):
        ratchet_path = Path(__file__).resolve().parents[1] / "anti_slop_ratchet.json"
        self.assertTrue(ratchet_path.is_file(), "anti_slop_ratchet.json must exist")
        data = json.loads(ratchet_path.read_text(encoding="utf-8"))
        self.assertIn("rust_allow_count", data)
        self.assertIn("oversized_files", data)
        self.assertEqual(anti_slop.main([]), 0)


if __name__ == "__main__":
    unittest.main()
