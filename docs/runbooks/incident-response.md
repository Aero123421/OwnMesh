# Respond to a control-plane incident

Use the canonical HTTPS origin from the guided deployment. Keep the offline Ed25519 private key offline. Its matching 32-byte public key must be bound as hex in `OWNMESH_BREAK_GLASS_PUBKEY` before an incident.

## Lock down the deployment

1. Sign in at `/login` and complete passkey step-up in `/settings/passkeys`. Send a same-origin `POST /v2/admin/lockdown` with that browser session. The JSON body can include a `reason` and a `ttl_ms` between 60,000 and 2,592,000,000. Omit the TTL for indefinite lockdown.
2. Check `GET /health/ready` for HTTP 503 with `lockdown_active: true`. Use `GET /v2/admin/lockdown` for the epoch and revocation status. During lockdown, sign in again before using this admin route.
3. Check the trigger response's `fanout.failed` and `d1_revoked`. The coordinator blocks new traffic even when D1 is unavailable. Lift requires D1 to revoke pre-lockdown credentials.

When browser authority is unavailable, sign a break-glass request with action `lockdown` and submit it to the same trigger endpoint.

## Lift lockdown with the offline key

1. Resolve the incident and restore D1. On the offline machine, generate a new 16 to 128 character base64url nonce and record a Unix timestamp in milliseconds.
2. Use the repository's `breakGlassMessage("lift", origin, nonce, timestampMs, "")` in [lockdown-coordinator.ts](../../packages/control-plane/src/lockdown-coordinator.ts) to produce the exact UTF-8 message. It includes the HTTPS origin, the SHA-256 digest of the empty reason, and a final newline for the empty TTL field. Sign the message with Ed25519 and hex-encode the 64-byte signature.
3. Move the signed request to the online machine. Within five minutes of its timestamp, send `POST /v2/admin/lockdown/lift` with `Content-Type: application/json` and body `{"break_glass":{"nonce":"…","timestamp_ms":0,"signature":"…"}}`, replacing the example values. Use a new nonce and signature for each retry. For a break-glass trigger, use action `lockdown` and sign the exact reason and TTL you submit.
4. If the lift returns HTTP 409 `revocation_pending`, restore D1 and retry with a fresh proof. Confirm that `/health/ready` reports `lockdown_active: false`. Readiness can still fail for other reasons.

## Contain a device

1. Identify the enrolled device ID. Send `POST /v1/devices/<id>/contain` with JSON `{"mode":"revoke","reason":"…"}` to revoke its cloud access. Use a stepped-up owner browser session or a bearer with `ownmesh.admin` and authority over the device.
2. To send `control.wipe`, use `"mode":"wipe"` with a stepped-up owner session and a same-origin request. The shipped agent records `wiped.flag` and exits with status 78 when it processes containment. Use your device-management process for credential erasure or data removal. A successful response confirms delivery to the room. The control plane records an acknowledgment if it receives a valid device signature at `POST /v1/devices/<id>/wipe-ack`.
3. If containment returns HTTP 202 with `next_action: "retry_contain"`, D1 has committed the revocation. Retry the same request to reach the room. A contained device can retrieve its signed tombstone when it reconnects with its agent credential.

## Export and verify the audit ledger

1. Save the NDJSON response from `GET /v2/admin/audit/export` as `audit.ndjson`. An owner session or a bearer with `ownmesh.admin` can export its own tenant's device events. Use an owner session and `?scope=deployment` to export deployment lockdown events. Earlier mixed-chain exports already in the operator's archive retain their original signatures.
2. The default export returns up to 5,000 recent entries and records a checkpoint for a nonempty export. If you need an earlier range, use `?from_seq=<sequence>`. An explicit sequence export leaves the default checkpoint intact.
3. On a trusted machine with the matching `SESSION_SECRET` in the process environment, run the shipped verifier from the repository root. For successive exports, compare each new slice's `genesis_prev_hash` with the preceding slice's `head_hash` at the matching sequence boundary.

   ```bash
   node --experimental-strip-types --input-type=module - audit.ndjson <<'JS'
   import { readFile } from "node:fs/promises";
   import { verifyAuditExport } from "./packages/control-plane/src/audit-ledger.ts";

   if (!process.env.SESSION_SECRET) throw new Error("SESSION_SECRET is required");
   const verdict = await verifyAuditExport(process.env.SESSION_SECRET, await readFile(process.argv[2], "utf8"));
   if (!verdict.ok) throw new Error(verdict.error);
   process.stdout.write(JSON.stringify(verdict.manifest) + "\n");
   JS
   ```
