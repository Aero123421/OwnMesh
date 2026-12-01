#!/usr/bin/env python3
"""Real Windows Scheduled Task + ownmeshd Named Pipe IPC lifecycle test.

Runs on Windows (including GitHub Actions `windows-latest`) against the built
`ownmesh.exe` and `ownmeshd.exe` binaries:
  1. `ownmesh service install` (auto-creates layout, exports & verifies Task XML)
  2. Idempotent re-install (`idempotent: true`)
  3. Live `ownmeshd` Named Pipe IPC verification:
     - First attempts real Scheduled Task `service start` -> `ownmeshd status` ->
       `service restart` -> `service stop` -> `service start` -> live `service uninstall`
       (proving live daemon is stopped and IPC is offline before record removal).
     - On sessionless CI runners where Windows Task Scheduler refuses
       `InteractiveToken` `/Run` without an active logon session, verifies
       the Scheduled Task install/XML/idempotent/uninstall contract AND runs
       real `ownmeshd.exe run` with Named Pipe IPC (`ownmeshd.exe status`)
       plus verifies `service uninstall` fails closed while a live daemon
       answers IPC, then succeeds once stopped.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TASK_NAME = "OwnMesh-ownmeshd"


def resolve_bin(env_name: str, binary_name: str) -> Path:
    override = os.environ.get(env_name)
    path = Path(override).resolve() if override else (ROOT / "target" / "debug" / binary_name).resolve()
    if not path.is_file():
        raise FileNotFoundError(
            f"missing {binary_name} at {path}; build it with `cargo build --locked -p ownmesh -p ownmeshd`"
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
        encoding="utf-8",
        errors="replace",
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


def wait_daemon_status(ownmeshd: Path, env: dict[str, str], *, want_online: bool, timeout_s: float = 15.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = run_cmd([str(ownmeshd), "status"], env=env, check=False, timeout=10)
        if want_online and proc.returncode == 0:
            return True
        if not want_online and proc.returncode != 0:
            return True
        time.sleep(0.2)
    return False


def main() -> int:
    if sys.platform != "win32":
        if os.environ.get("OWNMESH_REQUIRE_WINDOWS_SERVICE_TEST") == "1":
            print("ERROR: Windows service lifecycle test required on win32", file=sys.stderr)
            return 1
        print(f"skipping Windows Scheduled Task lifecycle test on {sys.platform}")
        return 0

    ownmesh = resolve_bin("OWNMESH_BIN", "ownmesh.exe")
    ownmeshd = resolve_bin("OWNMESHD_BIN", "ownmeshd.exe")
    base = Path(os.environ.get("LOCALAPPDATA") or os.environ["USERPROFILE"]).resolve()
    sandbox = base / f"om-ci-{os.getpid()}"
    sandbox.mkdir(parents=True, exist_ok=True)

    config_dir = sandbox / "cfg"
    state_dir = sandbox / "st"
    runtime_dir = sandbox / "run"

    env = os.environ.copy()
    env["OWNMESH_CONFIG_DIR"] = str(config_dir)
    env["OWNMESH_STATE_DIR"] = str(state_dir)
    env["OWNMESH_RUNTIME_DIR"] = str(runtime_dir)

    fg_proc: subprocess.Popen[str] | None = None
    try:
        # Clean up any leftover task from a previous run.
        run_cmd([str(ownmesh), "service", "uninstall"], env=env, check=False)

        # 1. Fresh install WITHOUT pre-creating config/state/runtime directories.
        install_proc = run_cmd(
            [str(ownmesh), "service", "install", "--executable", str(ownmeshd), "--json"],
            env=env,
            check=False,
        )
        if install_proc.returncode != 0:
            exported_dbg = run_cmd(
                ["schtasks", "/Query", "/TN", TASK_NAME, "/XML"], env=env, check=False
            )
            raise AssertionError(
                f"service install failed (rc={install_proc.returncode})\n"
                f"--- stdout ---\n{install_proc.stdout}\n"
                f"--- stderr ---\n{install_proc.stderr}\n"
                f"--- exported XML (rc={exported_dbg.returncode}) ---\n{exported_dbg.stdout}\n{exported_dbg.stderr}"
            )
        installed = json.loads(install_proc.stdout)
        assert installed.get("ok") is True, installed
        assert installed.get("installed") is True, installed
        assert installed.get("platform") == "windows", installed

        # Verify exported Task Scheduler XML carries the pinned executable & layout args.
        exported = run_cmd(["schtasks", "/Query", "/TN", TASK_NAME, "/XML"], env=env, check=True)
        assert "ownmeshd.exe" in exported.stdout, exported.stdout
        assert "--runtime-dir" in exported.stdout, exported.stdout
        assert "--config-dir" in exported.stdout, exported.stdout
        assert "--state-dir" in exported.stdout, exported.stdout

        # 2. Idempotent re-install must succeed cleanly.
        reinstalled = run_json(
            [str(ownmesh), "service", "install", "--executable", str(ownmeshd), "--json"],
            env=env,
        )
        assert reinstalled.get("ok") is True, reinstalled
        assert reinstalled.get("idempotent") is True, reinstalled

        # 3. Try real Scheduled Task start.
        start_proc = run_cmd([str(ownmesh), "service", "start", "--json"], env=env, check=False)
        if start_proc.returncode == 0:
            started = json.loads(start_proc.stdout)
            assert started.get("ok") is True, started
            assert started.get("running") is True, started
            run_cmd([str(ownmeshd), "status"], env=env, check=True)

            # Restart, stop, start again, then uninstall WHILE LIVE.
            restarted = run_json([str(ownmesh), "service", "restart", "--json"], env=env)
            assert restarted.get("ok") is True and restarted.get("running") is True, restarted
            run_cmd([str(ownmeshd), "status"], env=env, check=True)

            stopped = run_json([str(ownmesh), "service", "stop", "--json"], env=env)
            assert stopped.get("ok") is True and stopped.get("running") is False, stopped

            started_again = run_json([str(ownmesh), "service", "start", "--json"], env=env)
            assert started_again.get("ok") is True and started_again.get("running") is True, started_again
            run_cmd([str(ownmeshd), "status"], env=env, check=True)

            uninstalled = run_json([str(ownmesh), "service", "uninstall", "--json"], env=env)
            assert uninstalled.get("ok") is True and uninstalled.get("installed") is False, uninstalled
            assert wait_daemon_status(ownmeshd, env, want_online=False, timeout_s=5.0), (
                "ownmeshd remained reachable over Named Pipe IPC after live uninstall"
            )
            assert not (state_dir / "service" / "user-service.json").exists(), (
                "user-service.json survived clean uninstall"
            )
            query_after = run_cmd(["schtasks", "/Query", "/TN", TASK_NAME], env=env, check=False)
            assert query_after.returncode != 0, "Scheduled Task survived uninstall"
            print("Windows Scheduled Task + ownmeshd Named Pipe lifecycle test PASSED (interactive task)")
            return 0

        # Sessionless Windows runner fallback: Task Scheduler cannot run
        # InteractiveToken tasks without a desktop logon session. First verify
        # `service start --json` failed cleanly with a structured JSON envelope
        # (never masking a panic/crash) and dump diagnostics for CI logs.
        task_info = run_cmd(
            ["schtasks", "/Query", "/TN", TASK_NAME, "/V", "/FO", "LIST"],
            env=env,
            check=False,
        )
        print(
            f"NOTE: Scheduled Task /Run returned rc={start_proc.returncode} on sessionless runner.\n"
            f"--- start stdout ---\n{start_proc.stdout}\n"
            f"--- start stderr ---\n{start_proc.stderr}\n"
            f"--- schtasks /V /FO LIST ---\n{task_info.stdout}\n{task_info.stderr}",
            file=sys.stderr,
        )
        try:
            start_err = json.loads(start_proc.stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f"service start --json did not emit a structured JSON failure envelope "
                f"(rc={start_proc.returncode}): {exc}\nstdout:\n{start_proc.stdout}\nstderr:\n{start_proc.stderr}"
            ) from exc
        assert start_err.get("ok") is False, (
            f"unexpected non-error JSON from failed service start: {start_err}"
        )

        fg_proc = subprocess.Popen(
            [
                str(ownmeshd),
                "run",
                "--config-dir",
                str(config_dir),
                "--state-dir",
                str(state_dir),
                "--runtime-dir",
                str(runtime_dir),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert wait_daemon_status(ownmeshd, env, want_online=True, timeout_s=15.0), (
            "foreground ownmeshd.exe never answered Named Pipe IPC"
        )

        # Uninstall MUST fail closed while a live daemon still answers IPC,
        # preserving user-service.json so the operator can retry.
        fail_uninstall = run_cmd([str(ownmesh), "service", "uninstall", "--json"], env=env, check=False)
        assert fail_uninstall.returncode != 0, (
            f"uninstall must fail closed while ownmeshd still answers IPC: {fail_uninstall.stdout}"
        )
        assert (state_dir / "service" / "user-service.json").is_file(), (
            "user-service.json must be preserved when live IPC survives uninstall"
        )

        # Terminate foreground daemon, verify IPC offline, then retry uninstall.
        fg_proc.terminate()
        fg_proc.wait(timeout=10)
        fg_proc = None
        assert wait_daemon_status(ownmeshd, env, want_online=False, timeout_s=10.0), (
            "foreground ownmeshd.exe remained reachable after terminate"
        )

        uninstalled = run_json([str(ownmesh), "service", "uninstall", "--json"], env=env)
        assert uninstalled.get("ok") is True and uninstalled.get("installed") is False, uninstalled
        assert not (state_dir / "service" / "user-service.json").exists(), (
            "user-service.json survived clean uninstall"
        )
        query_after = run_cmd(["schtasks", "/Query", "/TN", TASK_NAME], env=env, check=False)
        assert query_after.returncode != 0, "Scheduled Task survived uninstall"

        print("Windows Scheduled Task + ownmeshd Named Pipe lifecycle test PASSED (sessionless + live IPC)")
        return 0
    finally:
        if fg_proc is not None and fg_proc.poll() is None:
            fg_proc.terminate()
            try:
                fg_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                fg_proc.kill()
        run_cmd(["schtasks", "/End", "/TN", TASK_NAME], env=env, check=False)
        run_cmd(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], env=env, check=False)
        shutil.rmtree(sandbox, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
