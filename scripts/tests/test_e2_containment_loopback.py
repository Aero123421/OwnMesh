#!/usr/bin/env python3
"""Real-binary × local workerd containment E2E: global lockdown + remote wipe (exit 78).

Proves the multi-process security containment invariants:
  1. Global lockdown trigger via signed Ed25519 break-glass closes/blocks public
     `/mcp` with HTTP 503 (`lockdown_active`), and lifting lockdown restores
     normal operations and device reconnection.
  2. Remote wipe (`POST /v1/devices/:id/contain` with `mode: "wipe"`) delivers
     a signed tombstone over WSS, causes real `ownmeshd` to post `/wipe-ack`,
     persist `wiped.flag`, and exit with code 78.
  3. Relaunching `ownmeshd run` after wipe exits immediately with code 78 before
     opening the daemon IPC endpoint.

No remote Cloudflare resource is accessed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_e2_workerd_loopback as e2  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]


def generate_break_glass_keypair(node: str) -> tuple[str, str]:
    """Generate an ephemeral Ed25519 keypair via Node crypto (pub hex, pkcs8 pem)."""
    script = (
        "const c = require('node:crypto');"
        "const { publicKey, privateKey } = c.generateKeyPairSync('ed25519');"
        "const raw = publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');"
        "const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });"
        "process.stdout.write(JSON.stringify({ pub: raw, pem }));"
    )
    out = subprocess.check_output([node, "-e", script], text=True)
    data = json.loads(out)
    return str(data["pub"]), str(data["pem"])


def sign_break_glass(
    node: str,
    pem: str,
    *,
    action: str,
    audience: str,
    reason: str = "",
    ttl_ms: int | None = None,
) -> dict[str, object]:
    nonce = secrets.token_urlsafe(24)
    timestamp_ms = int(time.time() * 1000)
    reason_hash = hashlib.sha256(reason.encode("utf-8")).hexdigest()
    ttl = "" if ttl_ms is None else str(ttl_ms)
    message = "\n".join(
        ["ownmesh.break-glass/v2", action, audience, nonce, str(timestamp_ms), reason_hash, ttl]
    )
    script = (
        "const c = require('node:crypto');"
        "const pem = process.env.BG_PEM;"
        "const msg = Buffer.from(process.env.BG_MSG, 'utf8');"
        "const sig = c.sign(null, msg, pem).toString('hex');"
        "process.stdout.write(sig);"
    )
    env = os.environ.copy()
    env["BG_PEM"] = pem
    env["BG_MSG"] = message
    sig = subprocess.check_output([node, "-e", script], text=True, env=env).strip()
    return {"nonce": nonce, "timestamp_ms": timestamp_ms, "signature": sig}


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_owner_cookie_token(secret: str, context: str, claims: dict[str, object]) -> str:
    body = b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), (context + body).encode("utf-8"), hashlib.sha256).digest()
    return f"{body}.{b64url(sig)}"


def main() -> int:
    cargo = e2.executable("cargo")
    corepack = e2.executable("corepack")
    node = e2.executable("node")
    port = e2.free_port()
    issuer = f"http://127.0.0.1:{port}"
    device_id = f"dev_contain_{uuid.uuid4().hex}"
    credential = f"om_dev_{secrets.token_hex(24)}"
    credential_hash = hashlib.sha256(credential.encode("utf-8")).hexdigest()
    admin_token = f"om_at_contain_admin_{secrets.token_hex(24)}"
    session_secret = secrets.token_hex(32)
    owner_token_hash = hashlib.sha256(secrets.token_hex(24).encode("utf-8")).hexdigest()
    core_key = secrets.token_hex(24)
    password = secrets.token_hex(16)
    service = f"dev.ownmesh.loopback-test.containment.{uuid.uuid4().hex}"
    bg_pub_hex, bg_priv_pem = generate_break_glass_keypair(node)

    wrangler_process: subprocess.Popen[bytes] | None = None
    daemon_process: subprocess.Popen[bytes] | None = None

    with e2.RetryingTemporaryDirectory(prefix="ownmesh-containment-") as raw:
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
                            "label": "Containment Workspace",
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
                    'display_name = "Containment E2E"',
                    "",
                ]
            ),
            encoding="utf-8",
        )
        (config_dir / "policy.toml").write_text(
            'schema_version = 1\npreset = "full_user_access"\n',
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
                "RUST_LOG": "ownmeshd=info",
            }
        )
        artifact_dir_raw = os.environ.get("OWNMESH_E2E_ARTIFACT_DIR")
        artifact_dir = Path(artifact_dir_raw).resolve() if artifact_dir_raw else None
        daemon_name = "ownmeshd.exe" if os.name == "nt" else "ownmeshd"
        if artifact_dir and not (artifact_dir / daemon_name).is_file():
            raise RuntimeError(f"release artifact directory lacks {daemon_name}: {artifact_dir}")
        log_path = temp / "ownmeshd-0.log"

        try:
            e2.run_checked(
                [cargo, "build", "--locked", "-p", "ownmeshd", "--bin", "ownmeshd", "--example", "e1_loopback_provision"],
                cwd=ROOT,
                env=base_env,
            )
            public_key = e2.run_checked(
                [cargo, "run", "--locked", "-q", "-p", "ownmeshd", "--example", "e1_loopback_provision", "--", "provision"],
                cwd=ROOT,
                env=base_env,
                capture=True,
            )
            e2.run_checked(
                e2.wrangler(corepack, "d1", "migrations", "apply", "DB", "--local", "--persist-to", str(persist)),
                cwd=e2.CONTROL_PLANE,
                env=base_env,
            )
            now = "2026-08-08T00:00:00.000Z"
            expires = "2099-01-01T00:00:00.000Z"
            scope = "ownmesh.read ownmesh.write ownmesh.exec ownmesh.session ownmesh.device ownmesh.admin offline_access"
            sql = " ".join(
                [
                    f"INSERT OR IGNORE INTO tenants (id,name,created_at) VALUES ('ten_default','Default','{now}');",
                    f"INSERT OR IGNORE INTO principals (id,tenant_id,kind,display_name,created_at) VALUES ('prin_dev','ten_default','human','Dev User','{now}');",
                    "INSERT OR IGNORE INTO oauth_clients (client_id,tenant_id,client_name,redirect_uris,created_at) VALUES ("
                    f"'client_ownmesh_cli','ten_default','OwnMesh CLI',{json.dumps(['http://127.0.0.1:8750/callback'])!r},'{now}');",
                    f"INSERT OR IGNORE INTO tenant_members (tenant_id,principal_id,role,created_at) VALUES ('ten_default','prin_dev','owner','{now}');",
                    e2.fixture_grant_sql(admin_token, "client_ownmesh_cli", "prin_dev", scope, "contain_admin", issuer, now),
                    f"INSERT INTO devices (id,tenant_id,principal_id,name,public_key,revoked,created_at,status) VALUES ({device_id!r},'ten_default','prin_dev','Containment binary',{public_key!r},0,'{now}','active');",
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
                    "--var", f"OWNMESH_BREAK_GLASS_PUBKEY:{bg_pub_hex}",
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

            binary = artifact_dir / daemon_name if artifact_dir else ROOT / "target" / "debug" / daemon_name
            daemon_process = e2.start_daemon(binary, base_env, log_path)
            e2.wait_for_ready(daemon_process, log_path)

            # 1. Trigger global lockdown via signed Ed25519 break-glass.
            reason = "nightly-e2e-lockdown"
            ttl_ms = 300_000
            lock_status, lock_body = e2.http_json(
                f"{issuer}/v2/admin/lockdown",
                method="POST",
                body={
                    "reason": reason,
                    "ttl_ms": ttl_ms,
                    "break_glass": sign_break_glass(
                        node, bg_priv_pem, action="lockdown", audience=issuer, reason=reason, ttl_ms=ttl_ms
                    ),
                },
            )
            if lock_status != 200:
                raise RuntimeError(f"break-glass lockdown trigger failed ({lock_status}): {lock_body}")

            # Public /mcp must now fail closed with 503 lockdown_active.
            mcp_status, mcp_body = e2.http_json(
                f"{issuer}/mcp",
                method="POST",
                headers={"authorization": f"Bearer {admin_token}"},
                body={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            if mcp_status != 503 or not isinstance(mcp_body, dict) or mcp_body.get("error") != "lockdown_active":
                raise RuntimeError(f"/mcp did not fail closed with 503 lockdown_active: status={mcp_status} body={mcp_body}")

            # Verify ownmeshd persisted its local lockdown containment flag while
            # lockdown is active (before lifting), proving fail-closed containment.
            lockdown_flag = state_dir / "lockdown.flag"
            deadline_flag = time.monotonic() + 15.0
            while time.monotonic() < deadline_flag and not lockdown_flag.is_file():
                time.sleep(0.1)
            if not lockdown_flag.is_file():
                raise RuntimeError(f"ownmeshd did not persist lockdown.flag at {lockdown_flag}")

            # Lift lockdown via signed Ed25519 break-glass.
            lift_status, lift_body = e2.http_json(
                f"{issuer}/v2/admin/lockdown/lift",
                method="POST",
                body={
                    "break_glass": sign_break_glass(
                        node, bg_priv_pem, action="lift", audience=issuer
                    ),
                },
            )
            if lift_status != 200:
                raise RuntimeError(f"break-glass lockdown lift failed ({lift_status}): {lift_body}")

            # Issue a fresh post-lockdown admin token (lockdown revokes tokens
            # issued before the trigger cutoff).
            post_lift_admin_token = f"om_at_contain_post_{secrets.token_hex(24)}"
            post_now = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(time.time() + 60))
            e2.run_checked(
                e2.wrangler(
                    corepack, "d1", "execute", "DB", "--local", "--persist-to", str(persist),
                    "--command",
                    e2.fixture_grant_sql(
                        post_lift_admin_token, "client_ownmesh_cli", "prin_dev", scope,
                        "contain_admin_post", issuer, post_now,
                    ),
                ),
                cwd=e2.CONTROL_PLANE,
                env=base_env,
            )

            # Wait for /mcp to recover, then restart ownmeshd cleanly after lockdown lift
            # (lockdown intentionally stops the live daemon connection).
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                st, _ = e2.http_json(
                    f"{issuer}/mcp",
                    method="POST",
                    headers={"authorization": f"Bearer {post_lift_admin_token}"},
                    body={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                if st == 200:
                    break
                time.sleep(0.25)
            else:
                raise RuntimeError("/mcp did not recover after lifting lockdown")

            # Stop locked-down daemon, clear local lockdown flag after lift, and
            # restart ownmeshd so it reconnects for the remote-wipe phase.
            e2.stop_process(daemon_process)
            lockdown_flag.unlink()
            log_path_wipe = temp / "ownmeshd-1.log"
            daemon_process = e2.start_daemon(binary, base_env, log_path_wipe)
            e2.wait_for_ready(daemon_process, log_path_wipe)

            # 2a. Negative security check: bearer token without fresh owner passkey MUST fail closed (403).
            bearer_wipe_status, bearer_wipe_body = e2.http_json(
                f"{issuer}/v1/devices/{device_id}/contain",
                method="POST",
                headers={"authorization": f"Bearer {post_lift_admin_token}"},
                body={"mode": "wipe", "reason": "bearer-must-fail"},
            )
            if bearer_wipe_status != 403 or not isinstance(bearer_wipe_body, dict) or bearer_wipe_body.get("error") != "owner_fresh_passkey_required":
                raise RuntimeError(
                    f"bearer wipe did not fail closed with 403 owner_fresh_passkey_required: "
                    f"status={bearer_wipe_status} body={bearer_wipe_body}"
                )

            # 2b. Seed an owner passkey session postdating lockdown and trigger remote wipe (mode=wipe).
            owner_sid = f"os_contain_{secrets.token_hex(12)}"
            owner_cred_id = f"cred_contain_{secrets.token_hex(12)}"
            owner_handle = f"wu_contain_{secrets.token_hex(12)}"
            owner_sql = " ".join(
                [
                    f"INSERT OR IGNORE INTO principals (id,tenant_id,kind,display_name,created_at,session_epoch) "
                    f"VALUES ('prin_owner','ten_default','human','Owner','{post_now}',1);",
                    f"INSERT OR IGNORE INTO tenant_members (tenant_id,principal_id,role,created_at) "
                    f"VALUES ('ten_default','prin_owner','owner','{post_now}');",
                    f"INSERT INTO owner_passkeys (credential_id,principal_id,webauthn_user_id,public_key,counter,transports_json,device_type,backed_up,created_at,label,rp_id) "
                    f"VALUES ({owner_cred_id!r},'prin_owner',{owner_handle!r},X'{'11'*32}',0,'[]','singleDevice',0,'{post_now}','CI','127.0.0.1');",
                    f"INSERT INTO owner_sessions (id,principal_id,credential_id,session_epoch,user_agent_hint,created_at,last_seen_at,expires_at) "
                    f"VALUES ({owner_sid!r},'prin_owner',{owner_cred_id!r},1,'Linux','{post_now}','{post_now}','2099-01-01T00:00:00.000Z');",
                ]
            )
            e2.run_checked(
                e2.wrangler(corepack, "d1", "execute", "DB", "--local", "--persist-to", str(persist), "--command", owner_sql),
                cwd=e2.CONTROL_PLANE,
                env=base_env,
            )
            now_ms = int(time.time() * 1000)
            session_cookie = sign_owner_cookie_token(
                session_secret,
                "ownmesh.owner.session.v2:",
                {
                    "v": 2,
                    "sid": owner_sid,
                    "sub": "prin_owner",
                    "tenant": "ten_default",
                    "aud": issuer,
                    "exp": now_ms + 3_600_000,
                    "nonce": f"s_{secrets.token_hex(12)}",
                },
            )
            manage_cookie = sign_owner_cookie_token(
                session_secret,
                "ownmesh.owner.presence.manage.v1:",
                {
                    "v": 1,
                    "purpose": "manage_passkeys",
                    "sid": owner_sid,
                    "sub": "prin_owner",
                    "tenant": "ten_default",
                    "aud": issuer,
                    "exp": now_ms + 240_000,
                    "nonce": f"m_{secrets.token_hex(12)}",
                },
            )
            wipe_status, wipe_body = e2.http_json(
                f"{issuer}/v1/devices/{device_id}/contain",
                method="POST",
                headers={
                    "cookie": f"__Host-ownmesh_owner={session_cookie}; __Host-ownmesh_manage={manage_cookie}",
                    "origin": issuer,
                    "sec-fetch-site": "same-origin",
                },
                body={"mode": "wipe", "reason": "nightly-e2e-remote-wipe"},
            )
            if wipe_status not in (200, 202):
                raise RuntimeError(f"remote wipe contain failed ({wipe_status}): {wipe_body}")

            # Real ownmeshd must process control.wipe / 410 tombstone, persist wiped.flag,
            # post /wipe-ack, and exit with code 78.
            try:
                rc = daemon_process.wait(timeout=30)
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError("ownmeshd did not exit after remote wipe") from exc
            daemon_process = None
            if rc != 78:
                raise RuntimeError(f"ownmeshd exited with {rc}, expected 78 after remote wipe")

            wiped_flag = state_dir / "wiped.flag"
            if not wiped_flag.is_file():
                raise RuntimeError(f"wiped.flag was not persisted at {wiped_flag}")

            # Confirm D1 recorded wipe_acked_at_ms from the device's signed /wipe-ack.
            ack_out = e2.run_checked(
                e2.wrangler(
                    corepack, "d1", "execute", "DB", "--local", "--persist-to", str(persist),
                    "--json", "--command",
                    f"SELECT wipe_acked_at_ms FROM device_containment WHERE device_id = {device_id!r};",
                ),
                cwd=e2.CONTROL_PLANE,
                env=base_env,
                capture=True,
            )
            if '"wipe_acked_at_ms": null' in ack_out or "wipe_acked_at_ms" not in ack_out:
                raise RuntimeError(f"device_containment.wipe_acked_at_ms was not recorded: {ack_out}")

            # 3. Relaunching ownmeshd after wipe must exit 78 immediately before opening IPC.
            relaunch = subprocess.run(
                [str(binary), "run"],
                cwd=ROOT,
                env=base_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            if relaunch.returncode != 78:
                raise RuntimeError(
                    f"wiped ownmeshd relaunch exited with {relaunch.returncode}, expected 78\n"
                    f"stdout={relaunch.stdout}\nstderr={relaunch.stderr}"
                )

            print(
                "E2 containment loopback PASSED: break-glass global lockdown (503 + lift recovery) "
                "and remote wipe (signed /wipe-ack + wiped.flag + exit 78 + relaunch exit 78)"
            )
            return 0
        except Exception as error:
            raise RuntimeError(f"{error}\n{e2.loopback_failure_logs(log_path)}") from error
        finally:
            e2.stop_process(daemon_process)
            e2.stop_process(wrangler_process)
            cleanup_env = base_env.copy()
            cleanup_env.pop("OWNMESH_E1_TEST_CREDENTIAL", None)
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
        print(f"E2 containment loopback failed: {error}", file=sys.stderr)
        raise SystemExit(1)
