#!/usr/bin/env python3
"""Adversarial installer checks (404/checksum/traversal/arch/partial/PATH quoting)."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SH_INSTALLER = ROOT / "installers" / "ownmesh-installer.sh"
PS_INSTALLER = ROOT / "installers" / "ownmesh-installer.ps1"
BINS = [
    "ownmesh",
    "ownmesh-tui",
    "ownmeshd",
    "ownmesh-session-host",
    "ownmesh-broker",
]


def _is_windows() -> bool:
    return os.name == "nt"


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _write_fake_bins(package: Path, windows: bool) -> None:
    package.mkdir(parents=True, exist_ok=True)
    for name in BINS:
        file_name = f"{name}.exe" if windows else name
        target = package / file_name
        if windows:
            # Minimal PE-less stub; installer only checks presence + hash path.
            target.write_bytes(b"MZ fake-ownmesh-binary " + name.encode() + b"\n")
        else:
            target.write_text(
                "#!/bin/sh\n"
                f'if [ "$1" = "--version" ]; then echo "ownmesh 1.1.0-test ({name})"; exit 0; fi\n'
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            target.chmod(target.stat().st_mode | stat.S_IEXEC)
    for meta in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", "README.md", "RELEASE_NOTES.md"):
        (package / meta).write_text(meta + "\n", encoding="utf-8")


def _asset_name() -> tuple[str, bool]:
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Windows":
        return "ownmesh-windows-x64.zip", True
    arch = "x64" if machine in {"x86_64", "amd64"} else "arm64" if machine in {"aarch64", "arm64"} else None
    if arch is None:
        raise unittest.SkipTest(f"unsupported arch {machine}")
    if system == "Linux":
        return f"ownmesh-linux-{arch}.tar.gz", False
    if system == "Darwin":
        return f"ownmesh-macos-{arch}.tar.gz", False
    raise unittest.SkipTest(f"unsupported OS {system}")


def _require_minisign() -> str:
    """Locate minisign, or skip unless this run is required to have it.

    The installers' whole point is signature verification, so CI must never
    report green without exercising it: `OWNMESH_REQUIRE_MINISIGN=1` (set by the
    workflows that install the pinned binary) turns a missing minisign into a
    failure. A developer running the suite locally gets a skip instead, matching
    how the PowerShell cases already behave when pwsh is absent.
    """
    path = shutil.which("minisign")
    if path:
        return path
    if os.environ.get("OWNMESH_REQUIRE_MINISIGN") == "1":
        raise AssertionError(
            "minisign is required for installer trust tests "
            "(OWNMESH_REQUIRE_MINISIGN=1)"
        )
    raise unittest.SkipTest(
        "minisign not found; install it or set OWNMESH_REQUIRE_MINISIGN=1 to require it"
    )


def _generate_trust(asset_dir: Path) -> tuple[Path, Path]:
    """Create an ephemeral minisign trust root and return (pub, secret)."""
    minisign = _require_minisign()
    key_dir = asset_dir / ".keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    pub = key_dir / "minisign.pub"
    sec = key_dir / "minisign.key"
    # minisign -G refuses overwrite; use unique paths.
    completed = subprocess.run(
        [minisign, "-G", "-p", str(pub), "-s", str(sec), "-W"],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"minisign keygen failed: {completed.stderr or completed.stdout}"
        )
    return pub, sec


def _sign_sums(sums_path: Path, secret: Path, sig_path: Path) -> None:
    minisign = _require_minisign()
    completed = subprocess.run(
        [minisign, "-S", "-s", str(secret), "-m", str(sums_path), "-x", str(sig_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"minisign sign failed: {completed.stderr or completed.stdout}"
        )


def _pack(package: Path, asset_dir: Path, asset_name: str, windows: bool) -> tuple[Path, Path]:
    asset_dir.mkdir(parents=True, exist_ok=True)
    asset_path = asset_dir / asset_name
    if windows:
        with zipfile.ZipFile(asset_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in package.iterdir():
                zf.write(path, arcname=path.name)
    else:
        with tarfile.open(asset_path, "w:gz") as tf:
            for path in package.iterdir():
                tf.add(path, arcname=path.name)
    digest = _sha256(asset_path)
    sums_path = asset_dir / "SHA256SUMS"
    sums_path.write_text(f"{digest}  {asset_name}\n", encoding="ascii", newline="\n")
    pub, sec = _generate_trust(asset_dir)
    # Publish the test trust root beside assets (operator override via OWNMESH_MINISIGN_PUB).
    published_pub = asset_dir / "minisign.pub"
    published_pub.write_bytes(pub.read_bytes())
    sig_path = asset_dir / "SHA256SUMS.minisig"
    _sign_sums(sums_path, sec, sig_path)
    return published_pub, sec


class InstallerAdversarialTests(unittest.TestCase):
    def test_unix_installer_is_posix_sh_and_rejects_line_breaks(self) -> None:
        if _is_windows():
            self.skipTest("unix installer")

        syntax = subprocess.run(
            ["sh", "-n", str(SH_INSTALLER)],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(syntax.returncode, 0, syntax.stdout + syntax.stderr)

        for unsafe in ("/tmp/ownmesh\nbad", "/tmp/ownmesh\rbad", "/tmp/ownmesh&bad"):
            env = os.environ.copy()
            env["OWNMESH_INSTALL_DIR"] = unsafe
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("shell metacharacters", failed.stderr)

    def test_unix_happy_and_adversarial(self) -> None:
        if _is_windows():
            self.skipTest("unix installer")
        if not SH_INSTALLER.is_file():
            self.fail("missing sh installer")
        asset_name, windows = _asset_name()
        if windows:
            self.skipTest("not unix host")

        with tempfile.TemporaryDirectory(prefix="ownmesh-installer-test-") as tmp:
            tmp_path = Path(tmp)
            package = tmp_path / "pkg"
            assets = tmp_path / "assets"
            install = tmp_path / "install"
            _write_fake_bins(package, windows=False)
            pub, _sec = _pack(package, assets, asset_name, windows=False)

            env = os.environ.copy()
            env["OWNMESH_ASSET_DIR"] = str(assets)
            env["OWNMESH_INSTALL_DIR"] = str(install)
            env["OWNMESH_NO_MODIFY_PATH"] = "1"
            env["OWNMESH_MINISIGN_PUB"] = str(pub)
            env.pop("OWNMESH_BASE_URL", None)

            completed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                0,
                completed.stdout + "\n" + completed.stderr,
            )
            self.assertIn("minisign: SHA256SUMS signature ok", completed.stdout + completed.stderr)
            smoke = subprocess.run(
                [str(install / "ownmesh"), "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(smoke.returncode, 0, smoke.stderr)
            self.assertIn("ownmesh", smoke.stdout.lower())
            for binary in (
                "ownmesh",
                "ownmesh-tui",
                "ownmeshd",
                "ownmesh-session-host",
                "ownmesh-broker",
            ):
                self.assertTrue((install / binary).is_file(), binary)

            # Checksum mismatch (signature still verifies; archive digest fails).
            bad = tmp_path / "bad-assets"
            shutil.copytree(assets, bad)
            with (bad / asset_name).open("ab") as handle:
                handle.write(b"corrupt")
            env["OWNMESH_ASSET_DIR"] = str(bad)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "rejected")
            env["OWNMESH_MINISIGN_PUB"] = str(bad / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("SHA-256 mismatch", failed.stderr)

            # Missing signature fails closed (never trusts bare SHA256SUMS).
            unsigned = tmp_path / "unsigned-assets"
            shutil.copytree(assets, unsigned)
            (unsigned / "SHA256SUMS.minisig").unlink()
            env["OWNMESH_ASSET_DIR"] = str(unsigned)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "unsigned-install")
            env["OWNMESH_MINISIGN_PUB"] = str(unsigned / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "minisig" in failed.stderr.lower() or "signature" in failed.stderr.lower(),
                failed.stderr,
            )

            # Tampered signature / wrong key fails closed.
            evil = tmp_path / "evil-sig"
            shutil.copytree(assets, evil)
            (evil / "SHA256SUMS.minisig").write_text("untrusted comment: corrupt\nbad\n", encoding="ascii")
            env["OWNMESH_ASSET_DIR"] = str(evil)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "evil-install")
            env["OWNMESH_MINISIGN_PUB"] = str(evil / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "minisign" in failed.stderr.lower() or "signature" in failed.stderr.lower(),
                failed.stderr,
            )

            # Traversal archive
            trav = tmp_path / "trav-assets"
            trav.mkdir()
            trav_pkg = tmp_path / "trav-pkg"
            trav_pkg.mkdir()
            evil = trav_pkg / "evil"
            evil.write_text("x", encoding="utf-8")
            trav_asset = trav / asset_name
            with tarfile.open(trav_asset, "w:gz") as tf:
                info = tarfile.TarInfo(name="../evil-ownmesh")
                data = b"evil"
                info.size = len(data)
                tf.addfile(info, fileobj=__import__("io").BytesIO(data))
            digest = _sha256(trav_asset)
            sums = trav / "SHA256SUMS"
            sums.write_text(f"{digest}  {asset_name}\n", encoding="ascii", newline="\n")
            pub_trav, sec_trav = _generate_trust(trav)
            (trav / "minisign.pub").write_bytes(pub_trav.read_bytes())
            _sign_sums(sums, sec_trav, trav / "SHA256SUMS.minisig")
            env["OWNMESH_ASSET_DIR"] = str(trav)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "trav-install")
            env["OWNMESH_MINISIGN_PUB"] = str(trav / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)

            # Partial archive (missing broker)
            partial_pkg = tmp_path / "partial-pkg"
            _write_fake_bins(partial_pkg, windows=False)
            (partial_pkg / "ownmesh-broker").unlink()
            partial_assets = tmp_path / "partial-assets"
            pub_partial, _ = _pack(partial_pkg, partial_assets, asset_name, windows=False)
            env["OWNMESH_ASSET_DIR"] = str(partial_assets)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "partial-install")
            env["OWNMESH_MINISIGN_PUB"] = str(pub_partial)
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)

            # Entry-count bomb
            bomb_assets = tmp_path / "bomb-assets"
            bomb_assets.mkdir()
            bomb_asset = bomb_assets / asset_name
            with tarfile.open(bomb_asset, "w:gz") as tf:
                for i in range(80):
                    # Directory headers are otherwise ignored by the allow-list,
                    # so this reaches the independent entry-count gate.
                    info = tarfile.TarInfo(name=f"pad-{i}/")
                    info.type = tarfile.DIRTYPE
                    tf.addfile(info)
            digest = _sha256(bomb_asset)
            sums = bomb_assets / "SHA256SUMS"
            sums.write_text(f"{digest}  {asset_name}\n", encoding="ascii", newline="\n")
            pub_bomb, sec_bomb = _generate_trust(bomb_assets)
            (bomb_assets / "minisign.pub").write_bytes(pub_bomb.read_bytes())
            _sign_sums(sums, sec_bomb, bomb_assets / "SHA256SUMS.minisig")
            env["OWNMESH_ASSET_DIR"] = str(bomb_assets)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "bomb-install")
            env["OWNMESH_MINISIGN_PUB"] = str(bomb_assets / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "entry count" in failed.stderr.lower() or "limit" in failed.stderr.lower(),
                failed.stderr,
            )

            # Oversized member (declared size over per-entry limit). Zeros compress tightly.
            class _ZeroReader:
                def __init__(self, n: int) -> None:
                    self.left = n

                def read(self, size: int = -1) -> bytes:
                    if self.left <= 0:
                        return b""
                    take = self.left if size < 0 else min(size, self.left)
                    self.left -= take
                    return b"\0" * take

            huge_assets = tmp_path / "huge-assets"
            huge_assets.mkdir()
            huge_asset = huge_assets / asset_name
            huge_size = 257 * 1024 * 1024  # just over 256 MiB cap
            with tarfile.open(huge_asset, "w:gz") as tf:
                info = tarfile.TarInfo(name="ownmesh")
                info.size = huge_size
                tf.addfile(info, fileobj=_ZeroReader(huge_size))
            digest = _sha256(huge_asset)
            sums = huge_assets / "SHA256SUMS"
            sums.write_text(f"{digest}  {asset_name}\n", encoding="ascii", newline="\n")
            pub_huge, sec_huge = _generate_trust(huge_assets)
            (huge_assets / "minisign.pub").write_bytes(pub_huge.read_bytes())
            _sign_sums(sums, sec_huge, huge_assets / "SHA256SUMS.minisig")
            env["OWNMESH_ASSET_DIR"] = str(huge_assets)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "huge-install")
            env["OWNMESH_MINISIGN_PUB"] = str(huge_assets / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "per-entry" in failed.stderr.lower() or "limit" in failed.stderr.lower(),
                failed.stderr,
            )

            # Duplicate required binary
            dup_pkg = tmp_path / "dup-pkg"
            _write_fake_bins(dup_pkg, windows=False)
            dup_assets = tmp_path / "dup-assets"
            dup_assets.mkdir()
            dup_asset = dup_assets / asset_name
            with tarfile.open(dup_asset, "w:gz") as tf:
                for path in dup_pkg.iterdir():
                    tf.add(path, arcname=path.name)
                # Second ownmesh under wrapper prefix — same base name after normalize.
                info = tarfile.TarInfo(name="wrapper/ownmesh")
                data = b"duplicate-ownmesh"
                info.size = len(data)
                tf.addfile(info, fileobj=__import__("io").BytesIO(data))
            digest = _sha256(dup_asset)
            sums = dup_assets / "SHA256SUMS"
            sums.write_text(f"{digest}  {asset_name}\n", encoding="ascii", newline="\n")
            pub_dup, sec_dup = _generate_trust(dup_assets)
            (dup_assets / "minisign.pub").write_bytes(pub_dup.read_bytes())
            _sign_sums(sums, sec_dup, dup_assets / "SHA256SUMS.minisig")
            env["OWNMESH_ASSET_DIR"] = str(dup_assets)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "dup-install")
            env["OWNMESH_MINISIGN_PUB"] = str(dup_assets / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "duplicate" in failed.stderr.lower() or "unexpected" in failed.stderr.lower(),
                failed.stderr,
            )

            # Symlink member
            link_assets = tmp_path / "link-assets"
            link_assets.mkdir()
            link_asset = link_assets / asset_name
            with tarfile.open(link_asset, "w:gz") as tf:
                info = tarfile.TarInfo(name="ownmesh")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                info.size = 0
                tf.addfile(info)
            digest = _sha256(link_asset)
            sums = link_assets / "SHA256SUMS"
            sums.write_text(f"{digest}  {asset_name}\n", encoding="ascii", newline="\n")
            pub_link, sec_link = _generate_trust(link_assets)
            (link_assets / "minisign.pub").write_bytes(pub_link.read_bytes())
            _sign_sums(sums, sec_link, link_assets / "SHA256SUMS.minisig")
            env["OWNMESH_ASSET_DIR"] = str(link_assets)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "link-install")
            env["OWNMESH_MINISIGN_PUB"] = str(link_assets / "minisign.pub")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "symlink" in failed.stderr.lower() or "link" in failed.stderr.lower(),
                failed.stderr,
            )

            # Unexpected member beside required set
            unexp_pkg = tmp_path / "unexp-pkg"
            _write_fake_bins(unexp_pkg, windows=False)
            (unexp_pkg / "evil-extra.so").write_bytes(b"evil")
            unexp_assets = tmp_path / "unexp-assets"
            pub_unexp, _ = _pack(unexp_pkg, unexp_assets, asset_name, windows=False)
            env["OWNMESH_ASSET_DIR"] = str(unexp_assets)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "unexp-install")
            env["OWNMESH_MINISIGN_PUB"] = str(pub_unexp)
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "unexpected" in failed.stderr.lower() or "refusing" in failed.stderr.lower(),
                failed.stderr,
            )

            # Non-file destinations fail before any binary replacement.
            rollback_pkg = tmp_path / "rollback-pkg"
            _write_fake_bins(rollback_pkg, windows=False)
            rollback_assets = tmp_path / "rollback-assets"
            pub_rb, _ = _pack(rollback_pkg, rollback_assets, asset_name, windows=False)
            rb_install = tmp_path / "rollback-install"
            rb_install.mkdir()
            old_bin = rb_install / "ownmesh"
            old_bin.write_text(
                "#!/bin/sh\necho ownmesh-old-marker\n",
                encoding="utf-8",
                newline="\n",
            )
            old_bin.chmod(old_bin.stat().st_mode | stat.S_IEXEC)
            tui_blocker = rb_install / "ownmesh-tui"
            tui_blocker.mkdir()
            (tui_blocker / "nested").write_text("x", encoding="utf-8")
            env["OWNMESH_ASSET_DIR"] = str(rollback_assets)
            env["OWNMESH_INSTALL_DIR"] = str(rb_install)
            env["OWNMESH_MINISIGN_PUB"] = str(pub_rb)
            env["OWNMESH_NO_MODIFY_PATH"] = "1"
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("non-file", failed.stderr.lower())
            self.assertIn("ownmesh-old-marker", old_bin.read_text(encoding="utf-8"))
            self.assertEqual(list(rb_install.glob(".ownmesh-backup.*")), [])

            # Force the second atomic move to fail after ownmesh was replaced. Rollback
            # must restore the marker and remove every binary that had no predecessor.
            shutil.rmtree(tui_blocker)
            shim_dir = tmp_path / "rollback-shim"
            shim_dir.mkdir()
            real_mv = shutil.which("mv")
            self.assertIsNotNone(real_mv)
            mv_shim = shim_dir / "mv"
            mv_shim.write_text(
                "#!/bin/sh\n"
                'for last_arg; do :; done\n'
                'if [ "$last_arg" = "$OWNMESH_TEST_FAIL_DEST" ]; then exit 91; fi\n'
                f"exec {shlex.quote(real_mv or '/bin/mv')} \"$@\"\n",
                encoding="utf-8",
                newline="\n",
            )
            mv_shim.chmod(mv_shim.stat().st_mode | stat.S_IEXEC)
            env["PATH"] = str(shim_dir) + os.pathsep + env["PATH"]
            env["OWNMESH_TEST_FAIL_DEST"] = str(rb_install / "ownmesh-tui")
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("previous binaries restored", failed.stderr.lower())
            self.assertIn("ownmesh-old-marker", old_bin.read_text(encoding="utf-8"))
            for binary in BINS[1:]:
                self.assertFalse((rb_install / binary).exists(), binary)
            self.assertEqual(list(rb_install.glob(".ownmesh-backup.*")), [])
            self.assertEqual(list(rb_install.glob(".*.new.*")), [])
            env["PATH"] = os.environ["PATH"]
            env.pop("OWNMESH_TEST_FAIL_DEST", None)

            # Unsupported arch simulation via uname override is hard in pure sh;
            # instead refuse bad OWNMESH_BASE_URL injection.
            env["OWNMESH_ASSET_DIR"] = str(assets)
            env["OWNMESH_BASE_URL"] = "https://evil.example/ownmesh"
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "url-install")
            # Asset dir short-circuits network, but BASE_URL is still validated up front.
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "allow-list" in failed.stderr or "refusing" in failed.stderr.lower(),
                failed.stderr,
            )

            # PATH quoting guidance for custom install dir with spaces
            spaced = tmp_path / "path with spaces" / "bin"
            env.pop("OWNMESH_BASE_URL", None)
            env["OWNMESH_ASSET_DIR"] = str(assets)
            env["OWNMESH_INSTALL_DIR"] = str(spaced)
            env["OWNMESH_NO_MODIFY_PATH"] = "0"
            env["OWNMESH_MINISIGN_PUB"] = str(pub)
            # Re-pack good assets (previous env only)
            completed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn('"' + str(spaced) + '"', completed.stdout + completed.stderr)

            # Simulated 404: missing asset in ASSET_DIR
            empty = tmp_path / "empty-assets"
            empty.mkdir()
            (empty / "SHA256SUMS").write_text("00  missing\n", encoding="ascii")
            env["OWNMESH_ASSET_DIR"] = str(empty)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "404")
            env.pop("OWNMESH_MINISIGN_PUB", None)
            failed = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertTrue(
                "not found" in failed.stderr.lower()
                or "asset" in failed.stderr.lower()
                or "minisign" in failed.stderr.lower()
                or "minisig" in failed.stderr.lower(),
                failed.stderr,
            )

    def test_windows_ps1_syntax_and_guards(self) -> None:
        if not PS_INSTALLER.is_file():
            self.fail("missing ps1 installer")
        text = PS_INSTALLER.read_text(encoding="utf-8")
        # Reject real invocation forms; comments alone are insufficient protection.
        # Reject real invocation forms; comments alone mentioning the banned names are OK
        # only when not used as executable statements.
        self.assertNotRegex(text, r"(?im)^\s*Invoke-Expression\b")
        self.assertNotRegex(text, r"(?im)^\s*iex\b")
        self.assertNotRegex(text, r"(?i)\|\s*iex\b")
        self.assertNotRegex(text, r"(?i)\birm\b[^\n]*\|\s*iex\b")
        self.assertIn("SHA-256 mismatch", text)
        self.assertIn("OWNMESH_BASE_URL", text)
        self.assertIn("Tls12", text)
        self.assertIn("SHA256SUMS.minisig", text)
        self.assertIn("minisign", text.lower())
        self.assertIn("pinned OwnMesh trust root", text)
        # Must not full-extract before validation.
        self.assertNotRegex(text, r"(?im)^\s*Expand-Archive\b")
        self.assertIn("Assert-ArchiveContractAndExtract", text)
        self.assertIn("MaxArchiveEntries", text)
        self.assertIn("MaxEntryUncompressedBytes", text)
        self.assertIn("MaxTotalUncompressedBytes", text)
        self.assertIn("duplicate archive member", text)
        self.assertIn("unexpected archive member", text)
        self.assertIn("Refusing existing non-file", text)
        self.assertIn("Refusing existing reparse point", text)
        self.assertIn("[IO.File]::Replace", text)
        self.assertIn("Move-InstalledBinary", text)
        self.assertIn("Stop-InstalledOwnMeshProcesses", text)
        self.assertIn("Invoke-OwnMeshSchTasks", text)
        self.assertIn("Get-OwnMeshFileSha256", text)
        self.assertIn("Restore-OwnMeshBackup", text)
        self.assertIn("Updated OwnMesh daemon did not become ready with the expected version", text)
        self.assertIn("Wait-OwnMeshDaemonReady", text)
        self.assertIn("Get-OwnMeshScheduledTaskRun", text)
        self.assertIn("OWNMESH_DAEMON_READY_TIMEOUT_SECONDS", text)
        self.assertIn("[Diagnostics.Stopwatch]::StartNew()", text)
        self.assertIn("$elapsed.ElapsedMilliseconds", text)
        self.assertNotIn(
            "$deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)", text
        )
        self.assertIn("PSNativeCommandUseErrorActionPreference", text)
        self.assertIn("ConvertFrom-Json -ErrorAction Stop", text)
        self.assertIn("a failed COM probe returns $null", text)
        # A single 500 ms sleep is the race this polling replaces: a healthy
        # daemon that needs longer must not trigger rollback (#154).
        self.assertNotRegex(text, r"(?im)^\s*Start-Sleep\s+-Milliseconds\s+500\b")
        # Windows PowerShell 5.1 NativeCommandError must not reach schtasks.exe.
        self.assertNotRegex(text, r"(?m)^\s*& schtasks\.exe\b")
        self.assertIn('cmd.exe /c "schtasks.exe /$Action /TN `"$TaskName`" 1>nul 2>nul"', text)
        # Hashing and Desktop cmdlets must not depend on Get-FileHash auto-load
        # when powershell.exe inherits a pwsh Core PSModulePath.
        self.assertNotRegex(text, r"(?im)\bGet-FileHash\b")
        self.assertIn('[Security.Cryptography.SHA256]::Create()', text)
        self.assertIn('Join-Path $PSHOME "Modules"', text)

    def test_windows_ps1_schtasks_helper_missing_task_on_powershell_51(self) -> None:
        if not _is_windows():
            self.skipTest("Windows PowerShell 5.1 only")
        powershell = shutil.which("powershell")
        if not powershell:
            self.skipTest("powershell.exe not available")
        text = PS_INSTALLER.read_text(encoding="utf-8")
        start = text.find("function Invoke-OwnMeshSchTasks")
        self.assertNotEqual(start, -1, "Invoke-OwnMeshSchTasks helper is missing")
        end = text.find("function Stop-InstalledOwnMeshProcesses", start)
        self.assertGreater(end, start, "could not bound Invoke-OwnMeshSchTasks")
        snippet = (
            text[start:end]
            + "$ErrorActionPreference = 'Stop'\n"
            + "Set-StrictMode -Version Latest\n"
            + "$primary = Invoke-OwnMeshSchTasks -Action Query -TaskName 'OwnMesh-ownmeshd'\n"
            + "$alt = Invoke-OwnMeshSchTasks -Action Query -TaskName 'OwnMesh\\ownmeshd'\n"
            + "Write-Output \"query-primary=$primary\"\n"
            + "Write-Output \"query-alt=$alt\"\n"
            + "cmd.exe /c \"schtasks.exe /Query /TN `\"OwnMesh-DoesNotExist-XYZ`\" 1>nul 2>nul\" | Out-Null\n"
            + "Write-Output \"query-fake=$LASTEXITCODE\"\n"
            + "if ($LASTEXITCODE -eq 0) { throw 'synthetic missing task must not look present' }\n"
        )
        completed = subprocess.run(
            [
                powershell,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                snippet,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        combined = completed.stdout + completed.stderr
        self.assertEqual(completed.returncode, 0, combined)
        self.assertIn("query-primary=", combined)
        self.assertIn("query-fake=", combined)
        self.assertNotIn("NativeCommandError", combined)
        self.assertNotIn("指定されたファイルが見つかりません", combined)

    def _ownmesh_ready_helpers(self) -> str:
        text = PS_INSTALLER.read_text(encoding="utf-8")
        start = text.find("function Get-OwnMeshScheduledTaskRun")
        self.assertNotEqual(start, -1, "Get-OwnMeshScheduledTaskRun helper is missing")
        end = text.find("function Stop-InstalledOwnMeshProcesses", start)
        self.assertGreater(end, start, "could not bound daemon-ready helpers")
        return text[start:end]

    def _pwsh_for_ready_fixtures(self) -> str:
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            self.skipTest("powershell not available")
        return pwsh

    def _write_status_stub(
        self,
        directory: Path,
        *,
        version: str,
        delay_ms: int = 0,
        never_ready: bool = False,
        fail_polls: int = 0,
    ) -> Path:
        script = directory / "ownmesh-status-stub.py"
        counter = directory / "ownmesh-status-count.txt"
        script.write_text(
            "\n".join(
                [
                    "import json, pathlib, sys, time",
                    f"delay = {delay_ms} / 1000",
                    "if delay:",
                    "    time.sleep(delay)",
                    "args = sys.argv[1:]",
                    "if args == ['--json', 'status']:",
                    f"    counter = pathlib.Path({str(counter)!r})",
                    "    poll = int(counter.read_text() or '0') + 1 if counter.exists() else 1",
                    "    counter.write_text(str(poll))",
                    f"    if poll <= {fail_polls}:",
                    "        print('daemon is not answering yet', file=sys.stderr)",
                    "        sys.exit(1)",
                    f"    version = '0.0.0-never' if {str(never_ready)} else {version!r}",
                    "    print(json.dumps({'schema_version': 1, 'daemon': {'version': version}}))",
                    "    sys.exit(0)",
                    "sys.exit(2)",
                    "",
                ]
            ),
            encoding="utf-8",
        )
        if _is_windows():
            stub = directory / "ownmesh.cmd"
            stub.write_text(
                f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n',
                encoding="ascii",
                newline="",
            )
            return stub
        stub = directory / "ownmesh"
        stub.write_text(
            f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(script))} \"$@\"\n",
            encoding="utf-8",
            newline="\n",
        )
        stub.chmod(stub.stat().st_mode | stat.S_IEXEC)
        return stub

    def _run_wait_ready(
        self,
        stub: Path,
        *,
        expected_version: str,
        timeout_seconds: int,
        poll_milliseconds: int = 200,
        task_run_ps: str = "$null",
    ) -> subprocess.CompletedProcess[str]:
        pwsh = self._pwsh_for_ready_fixtures()
        snippet = (
            self._ownmesh_ready_helpers()
            + "function Get-OwnMeshScheduledTaskRun { "
            + task_run_ps
            + " }\n"
            + f"$sw = [Diagnostics.Stopwatch]::StartNew()\n"
            + "try {\n"
            + f"    Wait-OwnMeshDaemonReady -OwnMeshPath {shlex.quote(str(stub))} "
            + f"-ExpectedVersion {shlex.quote(expected_version)} "
            + f"-TimeoutSeconds {timeout_seconds} -PollMilliseconds {poll_milliseconds}\n"
            + "    Write-Output (\"ready elapsed_ms={0}\" -f $sw.ElapsedMilliseconds)\n"
            + "} catch {\n"
            + "    Write-Output (\"failed elapsed_ms={0} err={1}\" -f $sw.ElapsedMilliseconds, $_.Exception.Message)\n"
            + "    exit 1\n"
            + "}\n"
        )
        return subprocess.run(
            [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", snippet],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

    def test_windows_ps1_delayed_daemon_ready_succeeds_without_rollback(self) -> None:
        # #154: a healthy daemon that needs more than 500 ms must not roll back.
        with tempfile.TemporaryDirectory(prefix="ownmesh-ready-delay-") as tmp:
            # The first status call fails noisily on native stderr, then a
            # later authenticated payload reports the expected version.
            stub = self._write_status_stub(
                Path(tmp), version="1.2.23", delay_ms=800, fail_polls=1
            )
            started = time.monotonic()
            completed = self._run_wait_ready(
                stub, expected_version="1.2.23", timeout_seconds=5, poll_milliseconds=100
            )
            elapsed_ms = (time.monotonic() - started) * 1000
            combined = completed.stdout + completed.stderr
            self.assertEqual(completed.returncode, 0, combined)
            self.assertIn("ready elapsed_ms=", combined)
            self.assertGreaterEqual(elapsed_ms, 800)
            self.assertLess(elapsed_ms, 15000)

    def test_windows_ps1_never_ready_daemon_fails_after_deadline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ownmesh-ready-never-") as tmp:
            stub = self._write_status_stub(
                Path(tmp), version="1.2.23", delay_ms=0, never_ready=True
            )
            started = time.monotonic()
            completed = self._run_wait_ready(
                stub, expected_version="1.2.23", timeout_seconds=2, poll_milliseconds=100
            )
            elapsed = time.monotonic() - started
            combined = completed.stdout + completed.stderr
            self.assertNotEqual(completed.returncode, 0, combined)
            self.assertIn("did not become ready with the expected version", combined)
            self.assertGreaterEqual(elapsed, 1.8)
            self.assertLess(elapsed, 6)

    def test_windows_ps1_disabled_task_fails_immediately(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ownmesh-ready-disabled-") as tmp:
            stub = self._write_status_stub(
                Path(tmp), version="1.2.23", delay_ms=0, never_ready=True
            )
            started = time.monotonic()
            completed = self._run_wait_ready(
                stub,
                expected_version="1.2.23",
                timeout_seconds=8,
                poll_milliseconds=200,
                task_run_ps="@{ State = 1; LastTaskResult = 2147942402 }",
            )
            elapsed = time.monotonic() - started
            combined = completed.stdout + completed.stderr
            self.assertNotEqual(completed.returncode, 0, combined)
            self.assertIn("Scheduled task is disabled", combined)
            self.assertLess(elapsed, 2)

    def test_windows_ps1_ready_stale_last_result_still_waits_for_status(self) -> None:
        """READY + leftover LastTaskResult is the previous run, not this instance."""
        with tempfile.TemporaryDirectory(prefix="ownmesh-ready-stale-") as tmp:
            stub = self._write_status_stub(
                Path(tmp), version="1.2.23", delay_ms=800
            )
            started = time.monotonic()
            completed = self._run_wait_ready(
                stub,
                expected_version="1.2.23",
                timeout_seconds=5,
                poll_milliseconds=100,
                task_run_ps="@{ State = 3; LastTaskResult = 2147942402 }",
            )
            elapsed_ms = (time.monotonic() - started) * 1000
            combined = completed.stdout + completed.stderr
            self.assertEqual(completed.returncode, 0, combined)
            self.assertIn("ready elapsed_ms=", combined)
            self.assertGreaterEqual(elapsed_ms, 800)
            self.assertLess(elapsed_ms, 15000)

    def test_windows_ps1_terminal_task_failure_after_running_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ownmesh-ready-taskfail-") as tmp:
            stub = self._write_status_stub(
                Path(tmp), version="1.2.23", delay_ms=0, never_ready=True
            )
            started = time.monotonic()
            completed = self._run_wait_ready(
                stub,
                expected_version="1.2.23",
                timeout_seconds=8,
                poll_milliseconds=200,
                task_run_ps=(
                    "if (-not (Test-Path variable:script:OwnMeshTaskPoll)) "
                    "{ $script:OwnMeshTaskPoll = 0 }; "
                    "$script:OwnMeshTaskPoll++; "
                    "if ($script:OwnMeshTaskPoll -eq 1) "
                    "{ return @{ State = 4; LastTaskResult = 267009 } }; "
                    "return @{ State = 3; LastTaskResult = 2147942402 }"
                ),
            )
            elapsed = time.monotonic() - started
            combined = completed.stdout + completed.stderr
            self.assertNotEqual(completed.returncode, 0, combined)
            self.assertIn("Scheduled task action failed with last run result", combined)
            self.assertLess(elapsed, 2)

    def test_windows_ps1_sha256_helper_with_core_psmodulepath(self) -> None:
        if not _is_windows():
            self.skipTest("Windows PowerShell 5.1 only")
        powershell = shutil.which("powershell")
        if not powershell:
            self.skipTest("powershell.exe not available")
        text = PS_INSTALLER.read_text(encoding="utf-8")
        start = text.find("function Get-OwnMeshFileSha256")
        self.assertNotEqual(start, -1, "Get-OwnMeshFileSha256 helper is missing")
        end = text.find("function Invoke-OwnMeshSchTasks", start)
        self.assertGreater(end, start, "could not bound Get-OwnMeshFileSha256")
        with tempfile.TemporaryDirectory(prefix="ownmesh-sha256-") as tmp:
            sample = Path(tmp) / "payload.bin"
            sample.write_bytes(b"ownmesh-sha256-probe\n")
            expected = _sha256(sample)
            snippet = (
                text[start:end]
                + "$ErrorActionPreference = 'Stop'\n"
                + "Set-StrictMode -Version Latest\n"
                + f"$actual = Get-OwnMeshFileSha256 -LiteralPath '{sample}'\n"
                + "Write-Output \"sha256=$actual\"\n"
            )
            env = os.environ.copy()
            # Same leak a pwsh parent gives powershell.exe on GitHub Actions.
            env["PSModulePath"] = str(Path(tmp) / "core-modules-only")
            completed = subprocess.run(
                [
                    powershell,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    snippet,
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            combined = completed.stdout + completed.stderr
            self.assertEqual(completed.returncode, 0, combined)
            self.assertIn(f"sha256={expected}", combined.lower())
            self.assertNotIn("CommandNotFoundException", combined)

    def test_unix_installer_restarts_a_stale_deleted_inode_daemon(self) -> None:
        """#150: a running ownmeshd whose image was replaced must be restarted.

        Linux reports such a process as `<path> (deleted)` in `/proc/<pid>/exe`.
        The installer previously compared that link for exact equality, missed
        the stale daemon, and skipped both the restart and the live version
        check while still reporting success.
        """
        if _is_windows() or platform.system() != "Linux":
            self.skipTest("/proc (deleted) semantics are Linux-specific")
        if not SH_INSTALLER.is_file():
            self.fail("missing sh installer")
        asset_name, windows = _asset_name()
        if windows:
            self.skipTest("not unix host")

        with tempfile.TemporaryDirectory(prefix="ownmesh-stale-daemon-") as tmp:
            tmp_path = Path(tmp)
            package = tmp_path / "pkg"
            assets = tmp_path / "assets"
            install = tmp_path / "install"
            trace = tmp_path / "cli-calls.log"

            # `ownmesh` records every subcommand so the test can prove the
            # restart and version health check ran; `ownmeshd` just blocks.
            _write_fake_bins(package, windows=False)
            (package / "ownmesh").write_text(
                "#!/bin/sh\n"
                f'printf "%s\\n" "$*" >> "{trace}"\n'
                'if [ "$1" = "--version" ]; then echo "ownmesh 1.1.0-test"; exit 0; fi\n'
                'if [ "$1" = "--json" ] && [ "$2" = "status" ]; then\n'
                '  echo \'{"version":"1.1.0-test"}\'; exit 0\n'
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
                newline="\n",
            )
            (package / "ownmesh").chmod(0o755)
            # `/proc/<pid>/exe` must name the installed ELF image, not a
            # script interpreter. Copy Python itself: Ubuntu 26.04's multicall
            # `sleep` exits when the copied executable is named `ownmeshd`.
            shutil.copyfile(sys.executable, package / "ownmeshd")
            (package / "ownmeshd").chmod(0o755)
            pub, _sec = _pack(package, assets, asset_name, windows=False)

            env = os.environ.copy()
            env["OWNMESH_ASSET_DIR"] = str(assets)
            env["OWNMESH_INSTALL_DIR"] = str(install)
            env["OWNMESH_NO_MODIFY_PATH"] = "1"
            env["OWNMESH_MINISIGN_PUB"] = str(pub)
            env.pop("OWNMESH_BASE_URL", None)

            first = subprocess.run(
                ["sh", str(SH_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(first.returncode, 0, first.stdout + first.stderr)

            # Start the installed daemon, then replace its executable so the
            # kernel marks the still-mapped inode as deleted.
            daemon = subprocess.Popen(
                [str(install / "ownmeshd"), "-I", "-S", "-c", "import time; time.sleep(120)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 10
                link = Path(f"/proc/{daemon.pid}/exe")
                while time.monotonic() < deadline and not link.exists():
                    time.sleep(0.05)

                replacement = tmp_path / "replacement-ownmeshd"
                replacement.write_text(
                    "#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n"
                )
                replacement.chmod(0o755)
                os.replace(replacement, install / "ownmeshd")

                self.assertEqual(
                    os.readlink(link),
                    f"{install.resolve() / 'ownmeshd'} (deleted)",
                    "fixture did not reproduce the stale-inode state at the install path",
                )

                trace.write_text("", encoding="utf-8")
                second = subprocess.run(
                    ["sh", str(SH_INSTALLER)],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(second.returncode, 0, second.stdout + second.stderr)
                self.assertIsNone(daemon.poll(), "daemon fixture exited during the installer run")
            finally:
                daemon.kill()
                daemon.wait(timeout=10)

            calls = trace.read_text(encoding="utf-8").splitlines()
            self.assertIn(
                "service restart",
                calls,
                f"stale daemon was not restarted; CLI calls were {calls}",
            )
            self.assertIn(
                "--json status",
                calls,
                f"daemon version health check was skipped; CLI calls were {calls}",
            )

    def test_sh_installer_requires_minisig_and_forbids_curl_pipe(self) -> None:
        text = SH_INSTALLER.read_text(encoding="utf-8")
        self.assertIn("SHA256SUMS.minisig", text)
        self.assertIn("require_verify_minisign", text)
        self.assertIn(
            'PINNED_MINISIGN_LINUX_X64_SHA256="f0a0954413df8531befed169e447a66da6868d79052ed7e892e50a4291af7ae0"',
            text,
        )
        self.assertIn('bootstrap_relpath="minisign-linux/x86_64/minisign"', text)
        self.assertIn("PINNED_MINISIGN_PUB_KEY", text)
        # No executable curl|sh pipeline (comments may discuss the anti-pattern).
        self.assertNotRegex(text, r"(?m)^[^#\n]*curl[^\n]*\|\s*sh")
        self.assertIn("Never pipe remote script", text)
        # Bounded member-by-member extract; no full-archive tar -xzf without member list.
        self.assertIn("MAX_ARCHIVE_ENTRIES", text)
        self.assertIn("MAX_ENTRY_UNCOMPRESSED_BYTES", text)
        self.assertIn("MAX_TOTAL_UNCOMPRESSED_BYTES", text)
        self.assertIn("safe_extract", text)
        self.assertIn("tar -tvzf", text)
        self.assertIn("tar -xOzf", text)
        # OwnMesh payload extract must stream single members (`$member`), not full-archive xzf.
        self.assertIn('tar -xOzf "$archive" -- "$member"', text)
        self.assertIn("SERVICE_WAS_RUNNING", text)
        self.assertIn('"$INSTALL_DIR/ownmesh" service restart', text)
        self.assertIn("updated daemon health check failed; previous binaries restored", text)
        # A stale daemon whose executable was replaced still reports its old
        # inode via `/proc/<pid>/exe` with a " (deleted)" suffix (#150). The
        # suffix must be stripped for the pathname comparison, and matching must
        # remain path-based rather than by process name.
        self.assertIn("proc_exe_is_install_daemon", text)
        self.assertIn('*" (deleted)") candidate="${candidate% (deleted)}" ;;', text)
        self.assertNotIn("pgrep -x ownmeshd 2>/dev/null || true)\n      SERVICE_WAS_RUNNING", text)
        self.assertNotRegex(
            text,
            r'(?m)^(?!\s*#)\s*tar\s+-xzf\s+"\$archive"\s*$',
        )
        if not _is_windows():
            self.skipTest("powershell execution only on Windows")
        # Run happy path when powershell is available.
        asset_name, windows = _asset_name()
        if not windows:
            self.skipTest("windows host required")
        # Prefer PowerShell 7 so a pwsh-hosted CI process does not pass a PS7-only
        # PSModulePath into Windows PowerShell 5.1 and break cmdlet auto-loading.
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            self.skipTest("powershell not available")
        with tempfile.TemporaryDirectory(prefix="ownmesh-ps-installer-") as tmp:
            tmp_path = Path(tmp)
            package = tmp_path / "pkg"
            assets = tmp_path / "assets"
            install = tmp_path / "install"
            package.mkdir()
            for binary in BINS:
                source = ROOT / "target" / "debug" / f"{binary}.exe"
                self.assertTrue(source.is_file(), f"cargo build must produce {source}")
                shutil.copy2(source, package / f"{binary}.exe")
            for meta in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.txt", "README.md", "RELEASE_NOTES.md"):
                source = ROOT / meta
                if source.is_file():
                    shutil.copy2(source, package / meta)
                else:
                    (package / meta).write_text(meta + "\n", encoding="utf-8")
            pub, _ = _pack(package, assets, asset_name, windows=True)
            env = os.environ.copy()
            env["OWNMESH_ASSET_DIR"] = str(assets)
            env["OWNMESH_INSTALL_DIR"] = str(install)
            env["OWNMESH_NO_MODIFY_PATH"] = "1"
            env["OWNMESH_MINISIGN_PUB"] = str(pub)

            completed = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(PS_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertIn(
                "minisign: SHA256SUMS signature ok",
                completed.stdout + completed.stderr,
            )
            version_match = re.search(
                r'(?m)^version = "([^"]+)"$',
                (ROOT / "Cargo.toml").read_text(encoding="utf-8"),
            )
            self.assertIsNotNone(version_match)
            expected_version = version_match.group(1) if version_match else ""
            for binary in BINS:
                installed = install / f"{binary}.exe"
                self.assertTrue(installed.is_file(), binary)
                smoke = subprocess.run(
                    [str(installed), "--version"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(smoke.returncode, 0, smoke.stdout + smoke.stderr)
                self.assertIn(binary, smoke.stdout.lower())
                self.assertIn(expected_version, smoke.stdout)

            # The published one-liner uses Windows PowerShell 5.1, often from a
            # pwsh parent that leaks Core's PSModulePath. Keep the inherited
            # env so a missing scheduled task and missing Get-FileHash both
            # stay non-fatal on the upgrade stop path.
            powershell51 = shutil.which("powershell")
            if powershell51:
                completed51 = subprocess.run(
                    [
                        powershell51,
                        "-NoProfile",
                        "-ExecutionPolicy",
                        "Bypass",
                        "-File",
                        str(PS_INSTALLER),
                    ],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                combined51 = completed51.stdout + completed51.stderr
                self.assertEqual(completed51.returncode, 0, combined51)
                self.assertIn("Stopping running OwnMesh components for upgrade", combined51)
                self.assertNotIn("NativeCommandError", combined51)

            # A file reparse point must be rejected before replacing any target.
            reparse_install = tmp_path / "reparse-install"
            reparse_install.mkdir()
            old_reparse_ownmesh = reparse_install / "ownmesh.exe"
            shutil.copy2(sys.executable, old_reparse_ownmesh)
            old_reparse_hash = _sha256(old_reparse_ownmesh)
            os.symlink(sys.executable, reparse_install / "ownmesh-tui.exe")
            env["OWNMESH_INSTALL_DIR"] = str(reparse_install)
            completed = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(PS_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("reparse point", (completed.stdout + completed.stderr).lower())
            self.assertEqual(_sha256(old_reparse_ownmesh), old_reparse_hash)
            self.assertEqual(list(reparse_install.glob(".ownmesh-backup-*")), [])

            # Deny deletion of the second existing target so Move-Item fails after
            # ownmesh.exe was replaced. The first target must be restored and no
            # later binary may remain as a partial new installation.
            import ctypes
            from ctypes import wintypes

            rollback_install = tmp_path / "rollback-install"
            rollback_install.mkdir()
            old_ownmesh = rollback_install / "ownmesh.exe"
            old_tui = rollback_install / "ownmesh-tui.exe"
            shutil.copy2(sys.executable, old_ownmesh)
            shutil.copy2(sys.executable, old_tui)
            old_ownmesh_hash = _sha256(old_ownmesh)
            old_tui_hash = _sha256(old_tui)
            create_file = ctypes.windll.kernel32.CreateFileW
            create_file.argtypes = [
                wintypes.LPCWSTR,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.LPVOID,
                wintypes.DWORD,
                wintypes.DWORD,
                wintypes.HANDLE,
            ]
            create_file.restype = wintypes.HANDLE
            close_handle = ctypes.windll.kernel32.CloseHandle
            close_handle.argtypes = [wintypes.HANDLE]
            close_handle.restype = wintypes.BOOL
            invalid_handle = ctypes.c_void_p(-1).value

            # A short-lived image/share lock must converge without leaving a
            # partial binary set. Release only after the staged host appears so
            # this deterministically exercises the bounded retry path.
            transient_install = tmp_path / "transient-lock-install"
            transient_install.mkdir()
            transient_host = transient_install / "ownmesh-session-host.exe"
            shutil.copy2(sys.executable, transient_host)
            transient_handle = create_file(
                str(transient_host),
                0x80000000,  # GENERIC_READ
                0x00000001,  # FILE_SHARE_READ (deny replacement/delete)
                None,
                3,  # OPEN_EXISTING
                0x00000080,  # FILE_ATTRIBUTE_NORMAL
                None,
            )
            self.assertNotEqual(transient_handle, invalid_handle)
            released = threading.Event()

            def release_transient_lock() -> None:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if list(transient_install.glob(".ownmesh-session-host.exe.new-*")):
                        time.sleep(0.4)
                        break
                    time.sleep(0.02)
                close_handle(transient_handle)
                released.set()

            release_thread = threading.Thread(target=release_transient_lock, daemon=True)
            release_thread.start()
            env["OWNMESH_INSTALL_DIR"] = str(transient_install)
            completed = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(PS_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            release_thread.join(timeout=16)
            self.assertTrue(released.is_set(), "transient lock was not released")
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            self.assertIn(
                "Waiting for a running OwnMesh process",
                completed.stdout + completed.stderr,
            )
            for binary in BINS:
                self.assertEqual(
                    _sha256(transient_install / f"{binary}.exe"),
                    _sha256(package / f"{binary}.exe"),
                    binary,
                )

            locked_handle = create_file(
                str(old_tui),
                0x80000000,  # GENERIC_READ
                0x00000001,  # FILE_SHARE_READ (deny replacement/delete)
                None,
                3,  # OPEN_EXISTING
                0x00000080,  # FILE_ATTRIBUTE_NORMAL
                None,
            )
            self.assertNotEqual(locked_handle, invalid_handle)
            env["OWNMESH_INSTALL_DIR"] = str(rollback_install)
            try:
                completed = subprocess.run(
                    [pwsh, "-NoProfile", "-File", str(PS_INSTALLER)],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
            finally:
                close_handle(locked_handle)
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn(
                "Atomic install failed; restoring backup",
                completed.stdout + completed.stderr,
            )
            self.assertEqual(_sha256(old_ownmesh), old_ownmesh_hash)
            self.assertEqual(_sha256(old_tui), old_tui_hash)
            for binary in BINS[2:]:
                self.assertFalse((rollback_install / f"{binary}.exe").exists(), binary)
            self.assertEqual(list(rollback_install.glob(".ownmesh-backup-*")), [])
            self.assertEqual(list(rollback_install.glob(".*.new-*")), [])
            self.assertEqual(list(rollback_install.glob(".*.restore-*")), [])
            self.assertEqual(list(rollback_install.glob(".*.failed-*")), [])

            # A signed checksum with a corrupted archive still fails before extraction.
            bad = tmp_path / "bad"
            shutil.copytree(assets, bad)
            with (bad / asset_name).open("ab") as handle:
                handle.write(b"x")
            env["OWNMESH_ASSET_DIR"] = str(bad)
            env["OWNMESH_INSTALL_DIR"] = str(tmp_path / "bad-install")
            env["OWNMESH_MINISIGN_PUB"] = str(bad / "minisign.pub")
            completed = subprocess.run(
                [pwsh, "-NoProfile", "-File", str(PS_INSTALLER)],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            combined = completed.stdout + completed.stderr
            self.assertIn("SHA-256 mismatch", combined)


PINNED_PUB_KEY = "RWSkRgn7PoGWxQVPfPTcZzF3P8Wi5JMb+EOydWtYYosHDIEsLUnGl8eI"


class UnixInstallerSupplyChainRegressionTests(unittest.TestCase):
    """#334 regressions: pinned key, exact hosts, sums, replay, downgrade, rollback."""

    def setUp(self) -> None:
        if _is_windows():
            self.skipTest("unix installer")
        self.asset_name, windows = _asset_name()
        if windows:
            self.skipTest("not unix host")
        self._tmp = tempfile.TemporaryDirectory(prefix="ownmesh-installer-334-")
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _assets(self, name: str, package: Path | None = None) -> tuple[Path, Path, Path]:
        if package is None:
            package = self.tmp / f"{name}-pkg"
            _write_fake_bins(package, windows=False)
        assets = self.tmp / f"{name}-assets"
        pub, sec = _pack(package, assets, self.asset_name, windows=False)
        return assets, pub, sec

    def _resign(self, assets: Path, sec: Path, sums_text: str) -> None:
        sums = assets / "SHA256SUMS"
        sums.write_text(sums_text, encoding="ascii", newline="\n")
        (assets / "SHA256SUMS.minisig").unlink()
        _sign_sums(sums, sec, assets / "SHA256SUMS.minisig")

    def _run(self, assets: Path, install: Path, **extra: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.update(
            {
                "OWNMESH_ASSET_DIR": str(assets),
                "OWNMESH_INSTALL_DIR": str(install),
                "OWNMESH_NO_MODIFY_PATH": "1",
            }
        )
        for key in ("OWNMESH_BASE_URL", "OWNMESH_MINISIGN_PUB", "OWNMESH_VERSION", "OWNMESH_ALLOW_DOWNGRADE"):
            env.pop(key, None)
        env.update(extra)
        return subprocess.run(
            ["sh", str(SH_INSTALLER)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

    def test_downloaded_minisign_pub_is_never_trusted(self) -> None:
        assets, pub, _ = self._assets("bypass")
        attacker_key = pub.read_text(encoding="ascii").splitlines()[1]
        # Old bypass: the pinned key hidden in the comment line satisfied a
        # substring check while minisign verified with the attacker key.
        (assets / "minisign.pub").write_text(
            f"untrusted comment: {PINNED_PUB_KEY}\n{attacker_key}\n", encoding="ascii"
        )
        install = self.tmp / "bypass-install"
        failed = self._run(assets, install)
        self.assertNotEqual(failed.returncode, 0, failed.stdout + failed.stderr)
        self.assertIn("minisign verification failed", failed.stderr)
        self.assertFalse((install / "ownmesh").exists())

    def test_override_key_must_be_exact_line_two(self) -> None:
        assets, pub, _ = self._assets("override")
        lines = pub.read_text(encoding="ascii").splitlines()
        cases = {
            "suffix": f"{lines[0]}\n{lines[1]} trailing\n",
            "comment-only": f"untrusted comment: {lines[1]}\n{PINNED_PUB_KEY}x\n",
            "extra-line": f"{lines[0]}\n{lines[1]}\n{lines[1]}\n",
            "no-comment": f"{lines[1]}\n{lines[1]}\n",
        }
        for label, body in cases.items():
            key_file = self.tmp / f"{label}.pub"
            key_file.write_text(body, encoding="ascii")
            failed = self._run(assets, self.tmp / f"{label}-install", OWNMESH_MINISIGN_PUB=str(key_file))
            self.assertNotEqual(failed.returncode, 0, label)
            self.assertIn("OWNMESH_MINISIGN_PUB", failed.stderr, label)
        ok = self._run(assets, self.tmp / "override-ok", OWNMESH_MINISIGN_PUB=str(pub))
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

    def test_duplicate_sha256sums_entry_is_refused(self) -> None:
        assets, pub, sec = self._assets("dup-sums")
        good = (assets / "SHA256SUMS").read_text(encoding="ascii")
        self._resign(assets, sec, good + f"{'0' * 64}  {self.asset_name}\n")
        failed = self._run(assets, self.tmp / "dup-install", OWNMESH_MINISIGN_PUB=str(pub))
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("duplicate", failed.stderr)

    def _with_release_meta(self, name: str, meta_version: str) -> tuple[Path, Path]:
        assets, pub, sec = self._assets(name)
        meta = assets / "ownmesh-release-meta.json"
        meta.write_text(
            '{\n  "schema_version": 1,\n  "version": "%s",\n  "channel": "stable"\n}\n' % meta_version,
            encoding="ascii",
        )
        sums = (assets / "SHA256SUMS").read_text(encoding="ascii")
        self._resign(assets, sec, sums + f"{_sha256(meta)}  ownmesh-release-meta.json\n")
        return assets, pub

    def test_release_meta_version_replay_is_refused(self) -> None:
        assets, pub = self._with_release_meta("replay", "1.0.0")
        failed = self._run(
            assets, self.tmp / "replay-install", OWNMESH_MINISIGN_PUB=str(pub), OWNMESH_VERSION="1.1.0-test"
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("version replay refused", failed.stderr)
        assets, pub = self._with_release_meta("meta-ok", "1.1.0-test")
        ok = self._run(
            assets, self.tmp / "meta-ok-install", OWNMESH_MINISIGN_PUB=str(pub), OWNMESH_VERSION="1.1.0-test"
        )
        self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)

    def test_downgrade_is_refused_unless_explicitly_allowed(self) -> None:
        assets, pub, _ = self._assets("downgrade")
        install = self.tmp / "downgrade-install"
        install.mkdir()
        current = install / "ownmesh"
        current.write_text('#!/bin/sh\necho "ownmesh 2.0.0"\n', encoding="utf-8", newline="\n")
        current.chmod(0o755)
        failed = self._run(assets, install, OWNMESH_MINISIGN_PUB=str(pub))
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("refusing downgrade from 2.0.0 to 1.1.0-test", failed.stderr)
        self.assertIn("2.0.0", current.read_text(encoding="utf-8"))
        allowed = self._run(assets, install, OWNMESH_MINISIGN_PUB=str(pub), OWNMESH_ALLOW_DOWNGRADE="1")
        self.assertEqual(allowed.returncode, 0, allowed.stdout + allowed.stderr)
        self.assertIn("1.1.0-test", current.read_text(encoding="utf-8"))

    def test_option_like_or_whitespace_member_names_are_refused(self) -> None:
        for label, member in (("dash", "-ownmesh"), ("space", "own mesh")):
            package = self.tmp / f"{label}-pkg"
            _write_fake_bins(package, windows=False)
            (package / member).write_text("x\n", encoding="utf-8")
            assets, pub, _ = self._assets(label, package)
            failed = self._run(assets, self.tmp / f"{label}-install", OWNMESH_MINISIGN_PUB=str(pub))
            self.assertNotEqual(failed.returncode, 0, label)
            self.assertTrue(
                "leading '-'" in failed.stderr or "refusing" in failed.stderr.lower(), failed.stderr
            )

    def test_base_url_requires_an_exact_allow_listed_host(self) -> None:
        assets, pub, _ = self._assets("hosts")
        for base in (
            "https://evil.github.com/x",
            "https://github.com.evil.example/x",
            "https://github.com:8443/x",
            "https://github-releases.githubusercontent.com/x",
        ):
            failed = self._run(assets, self.tmp / "hosts-install", OWNMESH_MINISIGN_PUB=str(pub), OWNMESH_BASE_URL=base)
            self.assertNotEqual(failed.returncode, 0, base)
            self.assertIn("allow-list", failed.stderr, base)

    def test_interrupted_replace_rolls_back_automatically(self) -> None:
        assets, pub, _ = self._assets("interrupt")
        install = self.tmp / "interrupt-install"
        install.mkdir()
        old = install / "ownmesh"
        old.write_text("#!/bin/sh\necho ownmesh-old-marker\n", encoding="utf-8", newline="\n")
        old.chmod(0o755)
        shim_dir = self.tmp / "interrupt-shim"
        shim_dir.mkdir()
        real_mv = shutil.which("mv") or "/bin/mv"
        shim = shim_dir / "mv"
        # Deliver SIGTERM to the installer while the third binary is replaced.
        shim.write_text(
            "#!/bin/sh\n"
            "for last_arg; do :; done\n"
            'if [ "$last_arg" = "$OWNMESH_TEST_KILL_DEST" ]; then kill -TERM "$PPID"; fi\n'
            f'exec {shlex.quote(real_mv)} "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        shim.chmod(0o755)
        failed = self._run(
            assets,
            install,
            OWNMESH_MINISIGN_PUB=str(pub),
            PATH=str(shim_dir) + os.pathsep + os.environ["PATH"],
            OWNMESH_TEST_KILL_DEST=str(install / "ownmeshd"),
        )
        self.assertEqual(failed.returncode, 143, failed.stdout + failed.stderr)
        self.assertIn("install interrupted; previous binaries restored", failed.stderr)
        self.assertIn("ownmesh-old-marker", old.read_text(encoding="utf-8"))
        for binary in BINS[1:]:
            self.assertFalse((install / binary).exists(), binary)
        self.assertEqual(list(install.glob(".ownmesh-backup.*")), [])
        self.assertEqual(list(install.glob(".*.new.*")), [])

    def test_installer_never_reads_a_minisign_pub_beside_the_script(self) -> None:
        text = SH_INSTALLER.read_text(encoding="utf-8")
        self.assertNotIn('$(dirname "$0")/minisign.pub', text)
        self.assertNotIn('$ASSET_DIR/minisign.pub', text)
        self.assertNotIn("grep -Fq \"$PINNED_MINISIGN_PUB_KEY\"", text)
        self.assertIn("--proto-redir '=https'", text)
        self.assertNotRegex(text, r"(?m)^[^#\n]*\bwget\s")
        self.assertNotIn('.new.$$', text)


_FAKE_CURL = """#!/bin/sh
# Test double: records each requested URL and never follows redirects itself.
out=""
url=""
while [ $# -gt 0 ]; do
  case "$1" in
    --location | -L) echo "curl was asked to follow redirects" >&2; exit 99 ;;
    --output) out="$2"; shift 2 ;;
    --) url="$2"; break ;;
    *) shift ;;
  esac
done
printf '%s\\n' "$url" >>"$OWNMESH_TEST_CURL_LOG"
: >"$out"
case "$OWNMESH_TEST_REDIRECT:$url" in
  serve:https://release-assets.githubusercontent.com/assets/*)
    name="${url##*/}"
    if [ -f "$OWNMESH_TEST_ASSETS/$name" ]; then
      cp -- "$OWNMESH_TEST_ASSETS/$name" "$out"
      printf '200 '
    else
      printf '404 '
    fi
    ;;
  serve:*) printf '302 https://release-assets.githubusercontent.com/assets/%s' "${url##*/}" ;;
  *) printf '302 %s' "$OWNMESH_TEST_REDIRECT" ;;
esac
"""


class UnixInstallerRedirectAndPathOrderTests(unittest.TestCase):
    """Neon PR 6b: hop-by-hop redirect validation and PATH-after-health-check.

    Signature verification is stubbed (OWNMESH_MINISIGN=true-like stub) so these
    run without minisign; trust-root behaviour is covered by the suites above.
    """

    def setUp(self) -> None:
        if _is_windows():
            self.skipTest("unix installer")
        self.asset_name, windows = _asset_name()
        if windows:
            self.skipTest("not unix host")
        self._tmp = tempfile.TemporaryDirectory(prefix="ownmesh-installer-6b-")
        self.tmp = Path(self._tmp.name)
        self.shims = self.tmp / "shims"
        self.shims.mkdir()
        for name, body in (("curl", _FAKE_CURL), ("fake-minisign", "#!/bin/sh\nexit 0\n")):
            shim = self.shims / name
            shim.write_text(body, encoding="utf-8", newline="\n")
            shim.chmod(0o755)
        self.pub = self.tmp / "operator.pub"
        self.pub.write_text(f"untrusted comment: test\n{PINNED_PUB_KEY}\n", encoding="ascii")
        self.curl_log = self.tmp / "curl.log"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _release(self, version_ok: bool = True) -> Path:
        package = self.tmp / "pkg"
        _write_fake_bins(package, windows=False)
        if not version_ok:
            broken = package / "ownmesh"
            broken.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8", newline="\n")
            broken.chmod(0o755)
        assets = self.tmp / "assets"
        assets.mkdir()
        archive = assets / self.asset_name
        with tarfile.open(archive, "w:gz") as tf:
            for path in package.iterdir():
                tf.add(path, arcname=path.name)
        (assets / "SHA256SUMS").write_text(f"{_sha256(archive)}  {self.asset_name}\n", encoding="ascii")
        (assets / "SHA256SUMS.minisig").write_text("stubbed\n", encoding="ascii")
        return assets

    def _run(self, **extra: str) -> subprocess.CompletedProcess[str]:
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("OWNMESH_") and key not in {"HOME", "SHELL"}
        }
        env.update(
            {
                "HOME": str(self.tmp / "home"),
                "SHELL": "/bin/bash",
                "PATH": str(self.shims) + os.pathsep + os.environ["PATH"],
                "OWNMESH_MINISIGN": str(self.shims / "fake-minisign"),
                "OWNMESH_MINISIGN_PUB": str(self.pub),
                "OWNMESH_TEST_CURL_LOG": str(self.curl_log),
            }
        )
        env.update(extra)
        (self.tmp / "home").mkdir(exist_ok=True)
        return subprocess.run(
            ["sh", str(SH_INSTALLER)],
            cwd=str(ROOT),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )

    def _requested(self) -> list[str]:
        if not self.curl_log.exists():
            return []
        return self.curl_log.read_text(encoding="utf-8").splitlines()

    def test_allow_listed_redirect_hops_are_followed_manually(self) -> None:
        assets = self._release()
        install = self.tmp / "install"
        done = self._run(
            OWNMESH_TEST_REDIRECT="serve",
            OWNMESH_TEST_ASSETS=str(assets),
            OWNMESH_INSTALL_DIR=str(install),
            OWNMESH_NO_MODIFY_PATH="1",
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue((install / "ownmesh").is_file())
        requested = self._requested()
        base = "https://github.com/Aero123421/OwnMesh/releases/latest/download/"
        for name in (self.asset_name, "SHA256SUMS", "SHA256SUMS.minisig"):
            hop = requested.index(base + name)
            self.assertEqual(requested[hop + 1], f"https://release-assets.githubusercontent.com/assets/{name}")

    def test_redirect_to_untrusted_scheme_or_host_is_refused_before_request(self) -> None:
        assets = self._release()
        for target, message in (
            ("http://release-assets.githubusercontent.com/x", "non-https"),
            ("https://evil.example/x", "allow-list"),
            ("https://github.com.evil.example/x", "allow-list"),
            ("https://user@github.com/x", "userinfo"),
        ):
            self.curl_log.unlink(missing_ok=True)
            install = self.tmp / "refused-install"
            failed = self._run(
                OWNMESH_TEST_REDIRECT=target,
                OWNMESH_TEST_ASSETS=str(assets),
                OWNMESH_INSTALL_DIR=str(install),
                OWNMESH_NO_MODIFY_PATH="1",
            )
            self.assertNotEqual(failed.returncode, 0, target)
            self.assertIn(message, failed.stderr, target)
            self.assertEqual(len(self._requested()), 1, f"{target}: hop was requested")
            self.assertFalse((install / "ownmesh").exists(), target)

    def test_redirect_chain_is_bounded_to_five_hops(self) -> None:
        assets = self._release()
        failed = self._run(
            OWNMESH_TEST_REDIRECT="https://github.com/Aero123421/OwnMesh/loop",
            OWNMESH_TEST_ASSETS=str(assets),
            OWNMESH_INSTALL_DIR=str(self.tmp / "loop-install"),
            OWNMESH_NO_MODIFY_PATH="1",
        )
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("refusing more than 5 redirects", failed.stderr)
        self.assertEqual(len(self._requested()), 6)

    def test_failed_install_never_modifies_shell_profiles(self) -> None:
        home = self.tmp / "home"
        failed = self._run(OWNMESH_ASSET_DIR=str(self._release(version_ok=False)))
        self.assertNotEqual(failed.returncode, 0, failed.stdout + failed.stderr)
        self.assertIn("installed binary did not start; previous binaries restored", failed.stderr)
        for profile in (".bashrc", ".zshrc", ".profile"):
            self.assertFalse((home / profile).exists(), profile)

        shutil.rmtree(self.tmp / "assets")
        shutil.rmtree(self.tmp / "pkg")
        done = self._run(OWNMESH_ASSET_DIR=str(self._release()))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn('export PATH="$HOME/.local/bin:$PATH"', (home / ".bashrc").read_text(encoding="utf-8"))

    def test_sh_installer_never_lets_curl_follow_redirects(self) -> None:
        text = SH_INSTALLER.read_text(encoding="utf-8")
        code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
        self.assertFalse([line for line in code if re.search(r"(--location|\scurl\b.*\s-L\b)", line)])
        loop = text[text.index("https_download() {") : text.index("\n}\n", text.index("https_download() {"))]
        self.assertIn('assert_safe_url "$dl_url"', loop)
        self.assertIn("%{redirect_url}", loop)
        # PATH persistence follows the final IN_REPLACE=0 and every health check.
        call = text.index("\nmaybe_add_to_path\n")
        self.assertGreater(call, text.rindex("\nIN_REPLACE=0\n"))
        self.assertGreater(call, text.index("updated daemon health check failed; previous binaries restored"))
        self.assertGreater(call, text.index("installed binary did not start; previous binaries restored"))
        self.assertEqual(text.count("\nmaybe_add_to_path\n"), 1)


class Ps1SupplyChainRegressionTests(unittest.TestCase):
    """#334 regressions for the Windows installer (static + pwsh helper execution)."""

    def test_ps1_trust_and_transport_guards(self) -> None:
        text = PS_INSTALLER.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?im)^[^#\n]*\bInvoke-WebRequest\b")
        self.assertIn("$request.AllowAutoRedirect = $false", text)
        self.assertIn('"Tls13"', text)
        self.assertNotIn('$PSScriptRoot "minisign.pub"', text)
        self.assertNotIn('Join-Path $AssetDir "minisign.pub"', text)
        self.assertNotIn('-notlike "*$PinnedMinisignPubKey*"', text)
        self.assertIn("$keyLine -cne $PinnedMinisignPubKey", text)
        self.assertIn("[IO.File]::Replace($Source, $Destination, [NullString]::Value)", text)
        self.assertNotIn("[IO.File]::Replace($Source, $Destination, $null)", text)
        self.assertIn("version replay refused", text)
        self.assertIn("Refusing downgrade from", text)
        self.assertNotIn("github-releases.githubusercontent.com", text)
        # PATH is persisted only after the post-install health check.
        self.assertLess(
            text.index("Post-install verification failed; previous binaries restored"),
            text.index('[Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")'),
        )

    def test_ps1_helpers_fail_closed_under_pwsh(self) -> None:
        pwsh = shutil.which("pwsh") or shutil.which("powershell")
        if not pwsh:
            self.skipTest("powershell not available")
        key = PINNED_PUB_KEY
        script = r"""
param([string]$Path, [string]$Work)
$ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
$names = @("Assert-SafeUrl", "Find-ChecksumInSums", "Compare-SemVer", "Write-OverridePublicKey")
$ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) |
    Where-Object { $names -contains $_.Name } | ForEach-Object { . ([scriptblock]::Create($_.Extent.Text)) }
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
function Throws([scriptblock]$Block) { try { & $Block; return "no-throw" } catch { return "throws" } }
$sums = Join-Path $Work "sums"
Set-Content $sums ("a" * 64 + "  x.zip`n" + "b" * 64 + " *x.zip")
$keyFile = Join-Path $Work "key.pub"
Set-Content $keyFile "untrusted comment: KEY`nKEY trailing".Replace("KEY", "%KEY%")
[ordered]@{
    subdomain = Throws { Assert-SafeUrl "https://evil.github.com/a" }
    port = Throws { Assert-SafeUrl "https://github.com:8443/a" }
    exact = Throws { Assert-SafeUrl "https://objects.githubusercontent.com/a" }
    duplicate = Throws { Find-ChecksumInSums -SumsPath $sums -AssetName "x.zip" }
    suffix_key = Throws { Write-OverridePublicKey -SourcePath $keyFile -Destination (Join-Path $Work "o") }
    prerelease = Compare-SemVer "1.2.0-rc.1" "1.2.0"
    downgrade = Compare-SemVer "1.1.0-test" "2.0.0"
} | ConvertTo-Json -Compress
""".replace("%KEY%", key)
        with tempfile.TemporaryDirectory(prefix="ownmesh-ps1-helpers-") as tmp:
            script_path = Path(tmp) / "helpers.ps1"
            script_path.write_text(script, encoding="utf-8")
            completed = subprocess.run(
                [pwsh, "-NoProfile", "-NonInteractive", "-File", str(script_path), "-Path", str(PS_INSTALLER), "-Work", tmp],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertEqual(
            result,
            {
                "subdomain": "throws",
                "port": "throws",
                "exact": "no-throw",
                "duplicate": "throws",
                "suffix_key": "throws",
                "prerelease": -1,
                "downgrade": -1,
            },
        )


class RenderDistributionTests(unittest.TestCase):
    def test_render_injects_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            checksums = tmp_path / "checksums"
            checksums.mkdir()
            assets = {
                "ownmesh-macos-arm64.tar.gz": "a" * 64,
                "ownmesh-macos-x64.tar.gz": "b" * 64,
                "ownmesh-linux-arm64.tar.gz": "c" * 64,
                "ownmesh-linux-x64.tar.gz": "d" * 64,
            }
            for name, digest in assets.items():
                (checksums / f"{name}.sha256").write_text(
                    f"{digest}  {name}\n", encoding="ascii", newline="\n"
                )
            out = tmp_path / "out"
            release = tmp_path / "release"
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "render_distribution.py"),
                    "--version",
                    "1.1.0",
                    "--checksums-dir",
                    str(checksums),
                    "--output-dir",
                    str(out),
                    "--release-assets-dir",
                    str(release),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            formula = (out / "homebrew/Formula/ownmesh.rb").read_text(encoding="utf-8")
            self.assertIn('version "1.1.0"', formula)
            for digest in assets.values():
                self.assertIn(digest, formula)
            self.assertTrue((release / "ownmesh.rb").is_file())
            self.assertIn("ownmesh --version", formula)


if __name__ == "__main__":
    raise SystemExit(unittest.main())
