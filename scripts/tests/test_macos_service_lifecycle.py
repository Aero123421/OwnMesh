#!/usr/bin/env python3
"""Real macOS LaunchAgent + ownmeshd IPC lifecycle integration test.

Runs on macOS (including GitHub Actions `macos-latest`) against the built
`ownmesh` and `ownmeshd` binaries. Verifies the exact user/TUI sequence:

  1. `ownmesh service install` (including automatic layout creation)
  2. Immediate `ownmesh service start` (regression guard for macOS
     `Bootstrap failed: 5: Input/output error` on already-loaded jobs)
  3. Live `ownmeshd` Unix socket + `ownmeshd status` + `service status --json`
  4. Idempotent re-install (`idempotent: true`)
  5. `ownmesh service restart` (bootout -> async teardown -> bootstrap -> IPC)
  6. `ownmesh service stop` -> stopped
  7. `ownmesh service start` from stopped state -> running
  8. `ownmesh service uninstall` -> plist removed & unloaded
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVICE_LABEL = "dev.ownmesh.ownmeshd"


def resolve_bin(env_name: str, binary_name: str) -> Path:
    override = os.environ.get(env_name)
    if override:
        path = Path(override).resolve()
    else:
        path = (ROOT / "target" / "debug" / binary_name).resolve()
    if not path.is_file():
        raise FileNotFoundError(
            f"missing {binary_name} binary at {path}; build it first with "
            f"`cargo build --locked -p ownmesh -p ownmeshd`"
        )
    return path


def run_cmd(
    argv: list[str],
    *,
    env: dict[str, str],
    check: bool = True,
    timeout: int = 45,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        argv,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"command failed (rc={proc.returncode}): {' '.join(argv)}\n"
            f"--- stdout ---\n{proc.stdout}\n"
            f"--- stderr ---\n{proc.stderr}"
        )
    return proc


def run_json(argv: list[str], *, env: dict[str, str]) -> dict:
    proc = run_cmd(argv, env=env, check=True)
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AssertionError(
            f"invalid JSON from {' '.join(argv)}: {exc}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        ) from exc


def dump_diagnostics(ownmesh: Path, env: dict[str, str]) -> None:
    uid = str(os.getuid())
    for label, cmd in (
        ("ownmesh service status", [str(ownmesh), "service", "status", "--json"]),
        ("launchctl print gui", ["launchctl", "print", f"gui/{uid}/{SERVICE_LABEL}"]),
        ("launchctl print user", ["launchctl", "print", f"user/{uid}/{SERVICE_LABEL}"]),
    ):
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
        print(f"=== {label} (rc={proc.returncode}) ===", file=sys.stderr)
        if proc.stdout:
            print(proc.stdout[:1200], file=sys.stderr)
        if proc.stderr:
            print(proc.stderr[:1200], file=sys.stderr)


def main() -> int:
    if sys.platform != "darwin":
        if os.environ.get("OWNMESH_REQUIRE_MACOS_SERVICE_TEST") == "1":
            print("ERROR: macOS service lifecycle test required on darwin", file=sys.stderr)
            return 1
        print(f"skipping macOS LaunchAgent lifecycle test on {sys.platform}")
        return 0

    ownmesh = resolve_bin("OWNMESH_BIN", "ownmesh")
    ownmeshd = resolve_bin("OWNMESHD_BIN", "ownmeshd")
    home = Path(os.path.realpath(os.environ["HOME"]))
    plist = home / "Library" / "LaunchAgents" / f"{SERVICE_LABEL}.plist"

    # Keep runtime_dir short (<104-byte macOS sun_path limit) and under $HOME
    # so every ancestor passes strict Unix custody validation.
    sandbox = home / f".om-ci-{os.getpid()}"
    sandbox.mkdir(mode=0o700, exist_ok=True)
    os.chmod(sandbox, 0o700)

    config_dir = sandbox / "cfg"
    state_dir = sandbox / "st"
    runtime_dir = sandbox / "run"

    env = os.environ.copy()
    env["OWNMESH_CONFIG_DIR"] = str(config_dir)
    env["OWNMESH_STATE_DIR"] = str(state_dir)
    env["OWNMESH_RUNTIME_DIR"] = str(runtime_dir)

    try:
        # Clean up any stale job from a previous aborted run.
        run_cmd([str(ownmesh), "service", "uninstall"], env=env, check=False)

        # 1. Fresh install WITHOUT pre-creating config/state/runtime dirs.
        installed = run_json(
            [str(ownmesh), "service", "install", "--executable", str(ownmeshd), "--json"],
            env=env,
        )
        assert installed.get("ok") is True, installed
        assert installed.get("installed") is True, installed
        assert installed.get("platform") == "macos", installed
        assert plist.is_file(), f"LaunchAgent plist missing at {plist}"

        # 2. Immediate `service start` right after `service install` (exact TUI
        #    setup/Repair Agent sequence).
        started = run_json([str(ownmesh), "service", "start", "--json"], env=env)
        assert started.get("ok") is True, started
        assert started.get("running") is True, started

        # 3. Verify live IPC socket, `ownmeshd status`, and `service status`.
        sock = runtime_dir / "ownmesh-daemon.sock"
        assert sock.exists(), f"daemon IPC socket missing at {sock}"
        run_cmd([str(ownmeshd), "status"], env=env, check=True)
        status = run_json([str(ownmesh), "service", "status", "--json"], env=env)
        assert status.get("installed") is True, status
        assert status.get("running") is True, status

        # 4. Idempotent re-install must report idempotent=true.
        reinstalled = run_json(
            [str(ownmesh), "service", "install", "--executable", str(ownmeshd), "--json"],
            env=env,
        )
        assert reinstalled.get("ok") is True, reinstalled
        assert reinstalled.get("idempotent") is True, reinstalled

        # 5. Restart exercises bootout -> async unload wait -> bootstrap -> IPC.
        restarted = run_json([str(ownmesh), "service", "restart", "--json"], env=env)
        assert restarted.get("ok") is True, restarted
        assert restarted.get("running") is True, restarted
        run_cmd([str(ownmeshd), "status"], env=env, check=True)

        # 6. Stop cleanly unloads the job while keeping the plist on disk.
        stopped = run_json([str(ownmesh), "service", "stop", "--json"], env=env)
        assert stopped.get("ok") is True, stopped
        assert stopped.get("running") is False, stopped
        assert plist.is_file(), "stop must keep LaunchAgent plist on disk"

        # 7. Start from stopped state bootstraps and brings IPC back up.
        restarted_from_stop = run_json([str(ownmesh), "service", "start", "--json"], env=env)
        assert restarted_from_stop.get("ok") is True, restarted_from_stop
        assert restarted_from_stop.get("running") is True, restarted_from_stop
        run_cmd([str(ownmeshd), "status"], env=env, check=True)

        # 8. Uninstall unloads the job and deletes the plist.
        uninstalled = run_json([str(ownmesh), "service", "uninstall", "--json"], env=env)
        assert uninstalled.get("ok") is True, uninstalled
        assert uninstalled.get("installed") is False, uninstalled
        assert not plist.exists(), f"LaunchAgent plist survived uninstall at {plist}"

        # Independently prove IPC is offline and launchd no longer has the job
        # BEFORE best-effort cleanup runs.
        post_status = run_cmd([str(ownmeshd), "status"], env=env, check=False)
        assert post_status.returncode != 0, (
            f"ownmeshd remained reachable after uninstall: {post_status.stdout}"
        )
        uid = str(os.getuid())
        for domain in (f"gui/{uid}", f"user/{uid}"):
            probe = run_cmd(["launchctl", "print", f"{domain}/{SERVICE_LABEL}"], env=env, check=False)
            assert probe.returncode != 0, (
                f"LaunchAgent job remained loaded in {domain} after uninstall:\n{probe.stdout}"
            )

        print("macOS LaunchAgent + ownmeshd IPC lifecycle test PASSED")
        return 0
    except Exception:
        dump_diagnostics(ownmesh, env)
        raise
    finally:
        run_cmd([str(ownmesh), "service", "uninstall"], env=env, check=False)
        uid = str(os.getuid())
        for domain in (f"gui/{uid}", f"user/{uid}"):
            subprocess.run(
                ["launchctl", "bootout", f"{domain}/{SERVICE_LABEL}"],
                capture_output=True,
                check=False,
            )
        if plist.exists():
            plist.unlink(missing_ok=True)
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
