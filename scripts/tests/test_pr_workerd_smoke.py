#!/usr/bin/env python3
"""Fast PR real-binary × local Wrangler/workerd smoke test (PR C / P1-1).

Exercises the critical cross-layer contract on PRs touching ownmeshd,
control-plane, schemas, or remote CLI commands:
  1. Local D1 migrations + Wrangler/workerd boot + `/health`.
  2. Real `ownmeshd` Agent WSS connect + live device presence.
  3. `/mcp` and `/mcp/v2` compact catalog discovery + legacy tool rejection.
  4. Real workspace `ownmesh_fs_write` / `ownmesh_fs_read` + grant taint refusal.
  5. Real `ownmesh` CLI binary over OAuth refresh + `/mcp` `ownmesh_exec`
     roundtrip (`ownmesh --json exec --device <id> ... -- /bin/echo <marker>`).

No remote Cloudflare resource is accessed.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_e2_workerd_loopback as e2  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]


def refresh_grant_sql(
    access_token: str,
    refresh_token: str,
    client: str,
    principal: str,
    scope: str,
    family: str,
    issuer: str,
    now: str,
) -> str:
    values = (
        hashlib.sha256(access_token.encode()).hexdigest(),
        hashlib.sha256(refresh_token.encode()).hexdigest(),
        client,
        principal,
        scope,
        family,
        "2099-01-01T00:00:00.000Z",
        "2099-01-01T00:00:00.000Z",
        now,
        f"{issuer}/mcp",
    )
    return (
        "INSERT INTO oauth_tokens (access_token_hash,refresh_token_hash,client_id,"
        "principal_id,scope,refresh_family,expires_at,refresh_expires_at,created_at,resource) "
        "VALUES (" + ",".join("'" + v.replace("'", "''") + "'" for v in values) + ");"
    )


def main() -> int:
    cargo = e2.executable("cargo")
    corepack = e2.executable("corepack")
    port = e2.free_port()
    issuer = f"http://127.0.0.1:{port}"
    device_id = f"dev_smoke_{uuid.uuid4().hex}"
    credential = f"om_dev_{secrets.token_hex(24)}"
    credential_hash = hashlib.sha256(credential.encode("utf-8")).hexdigest()
    access_token = f"om_at_smoke_{secrets.token_hex(24)}"
    read_token = f"om_at_smoke_read_{secrets.token_hex(24)}"
    other_token = f"om_at_smoke_other_{secrets.token_hex(24)}"
    cli_access_token = f"om_at_smoke_cli_{secrets.token_hex(24)}"
    cli_refresh_token = f"om_rt_smoke_cli_{secrets.token_hex(24)}"
    session_secret = secrets.token_hex(32)
    owner_token_hash = hashlib.sha256(secrets.token_hex(24).encode("utf-8")).hexdigest()
    core_key = secrets.token_hex(24)
    marker = secrets.token_hex(8)
    password = secrets.token_hex(16)
    service = f"dev.ownmesh.loopback-test.pr-smoke.{uuid.uuid4().hex}"

    wrangler_process: subprocess.Popen[bytes] | None = None
    daemon_process: subprocess.Popen[bytes] | None = None

    with e2.RetryingTemporaryDirectory(prefix="ownmesh-pr-smoke-") as raw:
        temp = Path(raw)
        config_dir = temp / "config"
        state_dir = temp / "state"
        runtime_dir = temp / "runtime"
        cache_dir = temp / "cache"
        keystore_dir = state_dir / "keystore"
        workspace_dir = temp / "workspace"
        persist = temp / "wrangler-state"
        for directory in (config_dir, state_dir, runtime_dir, cache_dir, keystore_dir, workspace_dir):
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.name != "nt":
                os.chmod(directory, 0o700)

        (state_dir / "workspaces.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "workspaces": [
                        {
                            "id": "ws_default",
                            "root": str(workspace_dir.resolve()),
                            "label": "Smoke Workspace",
                        },
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        (config_dir / "config.toml").write_text(
            "\n".join(
                [
                    "schema_version = 1",
                    'active_instance = "local"',
                    'lang = "en-US"',
                    "",
                    "[[instances]]",
                    'id = "local"',
                    f'base_url = "{issuer}"',
                    'display_name = "PR workerd smoke"',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (config_dir / "policy.toml").write_text(
            'schema_version = 1\npreset = "full_user_access"\n',
            encoding="utf-8",
        )
        scope = "ownmesh.read ownmesh.write ownmesh.exec ownmesh.session ownmesh.device offline_access"
        (state_dir / "auth_session.json").write_text(
            json.dumps(
                {
                    "issuer": issuer,
                    "client_id": "client_ownmesh_cli",
                    "device_id": device_id,
                    "has_refresh_token": True,
                    "scope": scope,
                }
            ),
            encoding="utf-8",
        )

        base_env = os.environ.copy()
        base_env.update(
            {
                "OWNMESH_CONFIG_DIR": str(config_dir),
                "OWNMESH_STATE_DIR": str(state_dir),
                "OWNMESH_RUNTIME_DIR": str(runtime_dir),
                "OWNMESH_CACHE_DIR": str(cache_dir),
                "OWNMESH_KEYSTORE_PASSWORD": password,
                "OWNMESH_LOOPBACK_TEST_KEYCHAIN_SERVICE": service,
                "OWNMESH_E1_TEST_KEYSTORE_DIR": str(keystore_dir),
                "OWNMESH_E1_TEST_ISSUER": issuer,
                "OWNMESH_E1_TEST_DEVICE_ID": device_id,
                "OWNMESH_E1_TEST_CREDENTIAL": credential,
                "OWNMESH_E1_TEST_HUMAN_REFRESH_TOKEN": cli_refresh_token,
                "RUST_LOG": "ownmeshd=info",
            }
        )
        log_path = temp / "ownmeshd-0.log"

        try:
            e2.run_checked(
                [cargo, "build", "--locked", "-p", "ownmesh", "-p", "ownmeshd", "--bins", "--example", "e1_loopback_provision"],
                cwd=ROOT,
                env=base_env,
            )
            public_key = e2.run_checked(
                [cargo, "run", "--locked", "-q", "-p", "ownmeshd", "--example", "e1_loopback_provision", "--", "provision"],
                cwd=ROOT,
                env=base_env,
                capture=True,
            )
            if len(public_key) != 64:
                raise RuntimeError("loopback provisioner returned an invalid public key")
            stored_human = e2.run_checked(
                [cargo, "run", "--locked", "-q", "-p", "ownmeshd", "--example", "e1_loopback_provision", "--", "provision-human"],
                cwd=ROOT,
                env=base_env,
                capture=True,
            )
            if stored_human != "stored":
                raise RuntimeError(f"failed to provision human refresh token: {stored_human}")

            e2.run_checked(
                e2.wrangler(corepack, "d1", "migrations", "apply", "DB", "--local", "--persist-to", str(persist)),
                cwd=e2.CONTROL_PLANE,
                env=base_env,
            )
            now = "2026-08-08T00:00:00.000Z"
            expires = "2099-01-01T00:00:00.000Z"
            sql = " ".join(
                [
                    f"INSERT OR IGNORE INTO tenants (id,name,created_at) VALUES ('ten_default','Default','{now}');",
                    f"INSERT OR IGNORE INTO principals (id,tenant_id,kind,display_name,created_at) VALUES ('prin_dev','ten_default','human','Dev User','{now}');",
                    f"INSERT OR IGNORE INTO principals (id,tenant_id,kind,display_name,created_at) VALUES ('prin_other','ten_default','human','Other User','{now}');",
                    "INSERT OR IGNORE INTO oauth_clients (client_id,tenant_id,client_name,redirect_uris,created_at) VALUES ("
                    f"'client_ownmesh_cli','ten_default','OwnMesh CLI',{json.dumps(['http://127.0.0.1:8750/callback'])!r},'{now}');",
                    f"INSERT OR IGNORE INTO tenant_members (tenant_id,principal_id,role,created_at) VALUES ('ten_default','prin_dev','owner','{now}');",
                    f"INSERT OR IGNORE INTO tenant_members (tenant_id,principal_id,role,created_at) VALUES ('ten_default','prin_other','member','{now}');",
                    e2.fixture_grant_sql(access_token, "client_ownmesh_cli", "prin_dev", scope + " ownmesh.admin", "smoke_owner", issuer, now),
                    e2.fixture_grant_sql(read_token, "client_ownmesh_cli", "prin_dev", scope, "smoke_read", issuer, now),
                    e2.fixture_grant_sql(other_token, "client_ownmesh_cli", "prin_other", scope, "smoke_other", issuer, now),
                    refresh_grant_sql(cli_access_token, cli_refresh_token, "client_ownmesh_cli", "prin_dev", scope + " ownmesh.admin", "smoke_cli", issuer, now),
                    f"INSERT INTO devices (id,tenant_id,principal_id,name,public_key,revoked,created_at,status) VALUES ({device_id!r},'ten_default','prin_dev','PR smoke',{public_key!r},0,'{now}','active');",
                    f"INSERT INTO device_credentials (credential_hash,device_id,tenant_id,principal_id,role,expires_at,revoked,created_at) VALUES ({credential_hash!r},{device_id!r},'ten_default','prin_dev','agent','{expires}',0,'{now}');",
                ]
            )
            e2.run_checked(
                e2.wrangler(corepack, "d1", "execute", "DB", "--local", "--persist-to", str(persist), "--command", sql),
                cwd=e2.CONTROL_PLANE,
                env=base_env,
            )

            wrangler_log = (temp / "wrangler.log").open("wb")
            wrangler_process = subprocess.Popen(
                e2.wrangler(
                    corepack, "dev", e2.CORE_WORKER,
                    "--config", str(e2.CONTROL_PLANE / "wrangler.jsonc"),
                    "--local", "--ip", "127.0.0.1", "--port", str(port),
                    "--persist-to", str(persist),
                    "--var", f"OAUTH_ISSUER:{issuer}",
                    "--var", f"LOOPBACK_CORE_KEY:{core_key}",
                    "--var", "OWNMESH_DEV_AUTH_BYPASS:true",
                    "--var", f"SESSION_SECRET:{session_secret}",
                    "--var", f"OWNER_TOKEN_HASH:{owner_token_hash}",
                    "--var", f"OWNMESH_ALLOWED_ORIGINS:{issuer}",
                    "--log-level", "info",
                    "--show-interactive-dev-session", "false",
                ),
                cwd=e2.CONTROL_PLANE,
                env=base_env,
                stdout=wrangler_log,
                stderr=subprocess.STDOUT,
            )
            wrangler_log.close()
            e2.wait_for_health(issuer, wrangler_process)

            # 1. Verify /mcp and /mcp/v2 catalog discovery + legacy rejection.
            e2.check_v2_discovery(issuer, access_token, other_token)

            # 2. Boot real ownmeshd and wait for authenticated WSS readiness.
            daemon_bin = ROOT / "target" / "debug" / ("ownmeshd.exe" if os.name == "nt" else "ownmeshd")
            cli_bin = ROOT / "target" / "debug" / ("ownmesh.exe" if os.name == "nt" else "ownmesh")
            daemon_process = e2.start_daemon(daemon_bin, base_env, log_path)
            e2.wait_for_ready(daemon_process, log_path)

            # 3. Verify workspace FS read/write + taint refusal through /mcp/v2.
            e2.check_v2_taint(issuer, read_token, access_token, device_id, workspace_dir, marker)

            # 4. Verify non-admin member cannot invoke admin containment endpoints.
            admin_status, _ = e2.http_json(
                f"{issuer}/v1/devices/{device_id}/contain",
                method="POST",
                headers={"authorization": f"Bearer {other_token}"},
                body={"mode": "revoke", "reason": "unauthorized-smoke"},
            )
            if admin_status != 403:
                raise RuntimeError(f"non-admin containment was not rejected with 403: status={admin_status}")

            # 5. Real ownmesh CLI remote `/mcp` exec roundtrip via OAuth refresh.
            echo_bin = "cmd" if os.name == "nt" else "/bin/echo"
            echo_args = ["/C", f"echo {marker}"] if os.name == "nt" else [marker]
            cli_proc = subprocess.run(
                [
                    str(cli_bin),
                    "--json",
                    "exec",
                    "--device",
                    device_id,
                    "--idempotency-key",
                    f"idem_pr_smoke_cli_{marker}",
                    "--",
                    echo_bin,
                    *echo_args,
                ],
                cwd=ROOT,
                env=base_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=45,
                check=False,
            )
            if cli_proc.returncode != 0:
                raise RuntimeError(
                    f"ownmesh --json exec --device failed (rc={cli_proc.returncode})\n"
                    f"stdout: {cli_proc.stdout}\nstderr: {cli_proc.stderr}"
                )
            cli_payload = json.loads(cli_proc.stdout)
            if marker not in json.dumps(cli_payload):
                raise RuntimeError(f"ownmesh remote exec output missing marker {marker}: {cli_payload}")

            print(
                f"PR workerd smoke PASSED: /mcp+/mcp/v2 catalog, taint refusal, non-admin 403, "
                f"and real ownmesh CLI -> OAuth refresh -> /mcp -> ownmeshd exec (marker={marker})"
            )
            return 0
        except Exception as error:
            raise RuntimeError(f"{error}\n{e2.loopback_failure_logs(log_path)}") from error
        finally:
            e2.stop_process(daemon_process)
            e2.stop_process(wrangler_process)
            cleanup_env = base_env.copy()
            cleanup_env.pop("OWNMESH_E1_TEST_CREDENTIAL", None)
            cleanup_env.pop("OWNMESH_E1_TEST_HUMAN_REFRESH_TOKEN", None)
            subprocess.run(
                [cargo, "run", "--locked", "-q", "-p", "ownmeshd", "--example", "e1_loopback_provision", "--", "cleanup"],
                cwd=ROOT,
                env=cleanup_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"PR workerd smoke failed: {error}", file=sys.stderr)
        raise SystemExit(1)
