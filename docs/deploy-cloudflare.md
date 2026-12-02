# Deploy OwnMesh Control Plane (Cloudflare)

OwnMesh does **not** require a vendor-hosted SaaS. Deploy this Worker to **your** Cloudflare account.

Standard deploy creates **only**:

| Resource | Binding | Purpose |
|---|---|---|
| Worker | — | OAuth, MCP `/mcp`, device APIs |
| D1 | `DB` | tenants, principals, OAuth clients/tokens, devices, grants, audit metadata, and bounded MCP operation envelopes/results (up to 256 KB, 7-day retention + 30-day tombstone; R2 relay and vendor telemetry stay off by default) |
| Durable Object | `DEVICE_ROOM` | per-device WebSocket room (hibernation) |
| Durable Object | `TRANSFER_ROOM` | transient encrypted transfer coordination |
| Durable Object | `OPERATION_ROOM` | tenant operation log when enabled |
| Durable Object | `LOCKDOWN_COORDINATOR` | deployment lockdown and credential revocation coordination |
| Durable Object | `AUDIT_LEDGER` | hash-chained incident events |

**Not** created (fail-closed): R2 buckets, Cloudflare TURN, relay queues.

## One-click deploy

Use Cloudflare’s **Deploy to Cloudflare** button (clones the repo, provisions bindings from `wrangler.jsonc`, builds & deploys):

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Aero123421/OwnMesh&path=packages/control-plane)

Docs: [Deploy to Cloudflare buttons](https://developers.cloudflare.com/workers/platform/deploy-buttons/)

> Monorepo note: the button treats `packages/control-plane` as the app root when `path=` is set. Ensure that package is self-contained (it is: own `package.json` + `wrangler.jsonc` + `migrations/`).

## Prerequisites (CLI path)

- Cloudflare account
- Node >= 22.6 and pnpm 9.15.0
- Logged in: `pnpm exec wrangler login`

## Guided deploy (recommended)

```bash
cd packages/control-plane
corepack enable
pnpm install --frozen-lockfile
pnpm run deploy:guided
```

The guided command opens Cloudflare sign-in when needed, creates or reuses the
single D1 database named `ownmesh`, applies migrations, deploys the Worker and
Durable Objects, and provisions secrets without writing a plaintext secret
file. It finishes by printing the owner sign-in URL, the one-time owner code,
and the canonical v2 MCP URL at `/mcp`. Use that URL as the OAuth resource.
Re-running it is idempotent: existing owner/signing secrets are not rotated.

For CI or an already-provisioned account, `pnpm run deploy` only applies
migrations and deploys. `pnpm run owner:init` rotates the one-time owner
bootstrap separately.

### Custom domain

To serve the control plane on your own hostname instead of `workers.dev`,
pass it to the guided deploy:

```bash
pnpm run deploy:guided --domain mesh.example.com
```

- The hostname must be an exact public DNS name on a zone in the same
  Cloudflare account; wildcards, IP addresses, and `workers.dev` hosts are
  refused. Wrangler attaches it as a Workers Custom Domain.
- `OAUTH_ISSUER` is pinned to `https://<host>` and uploaded as a secret, so it
  survives later plain `wrangler deploy` runs. Passkeys are bound to this
  hostname (WebAuthn RP ID), so choose it before you register the owner
  passkey. Changing it later requires new passkeys.
- Set up each device with `ownmesh setup --control-plane-url https://mesh.example.com --quickstart`.

### Local dev

```bash
pnpm exec wrangler dev
# Local D1 migrations:
pnpm exec wrangler d1 migrations apply DB --local
curl http://127.0.0.1:8787/health
```

### Secrets / vars

| Name | Required | Notes |
|---|---|---|
| `OAUTH_ISSUER` | optional | Defaults to request origin. `deploy:guided --domain <host>` pins it to `https://<host>` (see [Custom domain](#custom-domain)). |
| `OWNER_TOKEN_HASH` | **required by default** | SHA-256 of the high-entropy, one-time passkey bootstrap code. `pnpm run owner:init` creates it without storing the plaintext code in D1. |
| `AUTH_PROVIDER` | optional | External identity service for multi-user deployments. When omitted, the built-in single-owner passkey login is used. |
| `OWNMESH_DEV_AUTH_BYPASS` | optional, default `false` | Local/test-only escape hatch for `login_hint`. Never enable against production data. |
| `ALLOW_DYNAMIC_CLIENT_REGISTRATION` | optional, default `true` | Enables one-URL ChatGPT setup. Exact ChatGPT public callbacks register statelessly; all other DCR requires a tenant `ownmesh.device` token. Set `false` to require manual client provisioning. |
| `OWNMESH_ALLOWED_ORIGINS` | optional | Comma-separated additional exact origins accepted by device WebSockets. The issuer origin is accepted automatically. |
| `MCP_OPS_MAX_PER_TENANT` | optional, default `20000` | Per-tenant cap on durable `mcp_operations` rows (live ops + unexpired keyed idempotency tombstones). Invalid values fail closed to `20000`. At 60% utilization, MCP tool responses include `mcp_ops_quota_pressure` and `ownmesh_inspect` with `mode: "diagnose"` reports `control_plane.mcp_ops_quota`. Exhaustion remains fail-closed (`OWNMESH_E_MCP_OP_QUOTA`). |
| `AUDIT_RETENTION_DAYS` | optional, default `30` | Audit metadata retention in days. Values above 365 are clamped; invalid values use 30. Cleanup is amortized in indexed batches. |
| `AUDIT_MAX_PER_TENANT` | optional, default `50000` | Hard admission cap for retained audit rows per tenant. Values above 1,000,000 are clamped; invalid values use 50,000. At the cap, the audit append fails closed instead of growing D1 indefinitely. |
| `MCP_MAX_TIMEOUT_MS` | optional, default `300000` | Synchronous `timeout_ms` clamp for `command_run` / `command_shell`. Invalid values fail closed to `300000`. Hard ceiling is `3600000` (1 hour). Detached commands (`detach: true`) ignore this clamp and use a 24-hour correlation TTL instead of the five-minute dispatch expiry. |
| `SESSION_SECRET` | **required** | Signs owner sessions and internal Worker→DO contexts. `owner:init` creates it if absent. **Do not commit secrets.** |
| `WEBAUTHN_RP_ID` | optional | WebAuthn RP ID for owner passkeys. Must be the issuer host or a parent domain of it (for example `example.com` for `ownmesh.example.com`); any other value is ignored and the issuer host is used. Sign-in offers only passkeys registered for the current RP ID. |
| `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, `VAPID_SUBJECT` | optional | Web Push for approval notifications. Set all three as secrets: the base64url uncompressed P-256 public key, the base64url 32-byte private scalar, and a `mailto:` or `https:` contact. Without all three, push stays off and the settings page says so. |

`owner:init` sends values directly to Wrangler over stdin and prints only the
one-time bootstrap code. Open `/login`, enter it once, and register a passkey;
subsequent sign-ins do not accept the bootstrap code.

Owner sessions are D1 rows (`owner_sessions`); the cookie only names one, so
sign-out, passkey removal, recovery, and **Sign out everywhere** end sessions on
the server immediately. `/settings/passkeys` lists passkeys and sessions and,
after a fresh passkey check, adds (up to 16), renames, or removes passkeys (the
last passkey for the current RP ID cannot be removed) and creates one-time
recovery codes. D1 stores only an HMAC of each code, keyed by `SESSION_SECRET`.
`/recover` redeems one code to register a new passkey and ends every other
session.

If every passkey and recovery code is lost, run
`pnpm run owner:init -- --reset-passkey`. The reset keeps `SESSION_SECRET` (it
also signs Durable Object traffic), deletes the owner's passkeys, sessions, and
recovery codes, revokes the owner's OAuth tokens and pending approval authority
(credential generation, revocation epoch, and session epoch all advance), and
issues a new bootstrap code. Passkeys registered before migration
`0024_owner_passkey_lifecycle` carry no RP ID and are not offered at sign-in;
reset or use a recovery code after upgrading.

To enable approval notifications, generate a VAPID key pair once, for example
with Node.js:

```bash
node -e 'crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},true,["sign"]).then(async k=>{const j=await crypto.subtle.exportKey("jwk",k.privateKey);const p=Buffer.from(await crypto.subtle.exportKey("raw",k.publicKey)).toString("base64url");console.log("VAPID_PUBLIC_KEY="+p+"\nVAPID_PRIVATE_KEY="+j.d)})'
pnpm exec wrangler secret put VAPID_PUBLIC_KEY
pnpm exec wrangler secret put VAPID_PRIVATE_KEY
pnpm exec wrangler secret put VAPID_SUBJECT   # e.g. mailto:you@example.com
```

Then open `/settings/passkeys` on each phone or computer and choose **Enable
notifications** (on iPhone and iPad, add OwnMesh to the Home Screen first). A
notification names no command, path, or AI text and cannot approve anything; it
opens `/approve?operation_id=…`, where an owner session sees the review page and
approving still needs a fresh passkey assertion.

### Cloudflare Access email OTP

Cloudflare Access email OTP is an optional **outer gate for a separate operator
dashboard**, not a replacement for OwnMesh OAuth, passkeys, or device policy.
Do not put an interactive Access challenge in front of the OwnMesh MCP hostname:
ChatGPT and enrolled Agents must reach `/.well-known/*`, `/oauth/*`, `/mcp`,
`/agent/connect`, and `/v1/devices/*` without an Access login page in the middle.
Protecting those routes would break OAuth discovery/token exchange or the Agent
WebSocket rather than add useful security.

OwnMesh does not currently ship a separate admin dashboard, so the recommended
single-owner setup is the built-in `/login` passkey flow. If a future deployment
adds an operator-only UI, place it on a distinct hostname or narrowly scoped
path, allow only the owner's exact email, and keep all protocol endpoints on the
unmodified OwnMesh hostname. Access OTPs are single-use and expire after ten
minutes; see Cloudflare's [One-time PIN login](https://developers.cloudflare.com/cloudflare-one/integrations/identity-providers/one-time-pin/)
and [Access policy](https://developers.cloudflare.com/cloudflare-one/access-controls/policies/)
documentation.

Manual example (do not commit values):

```bash
pnpm exec wrangler secret put SESSION_SECRET
pnpm exec wrangler secret put OWNER_TOKEN_HASH
```

Reference `.dev.vars.example` in this package for local-only vars.

## What gets provisioned (from wrangler.jsonc)

```jsonc
d1_databases: [{ binding: "DB", database_name: "ownmesh", migrations_dir: "migrations" }]
durable_objects.bindings: [{ name: "DEVICE_ROOM", class_name: "DeviceRoom" }, { name: "OPERATION_ROOM", class_name: "OperationRoom" }]
ratelimits: [{ name: "AUTH_RATE_LIMITER", ... }, { name: "MCP_RATE_LIMITER", ... }]
triggers: { crons: ["*/5 * * * *"] } // scheduled retention drain (Issue #224)
// no r2_buckets, no turn
```

The rate-limit bindings are coarse abuse/cost guards. They run before D1 access,
use hashed credentials (or a hashed connecting IP fallback), and never replace
OAuth scopes, device policy, operation binding, or replay protection.

## Capacity and cost guardrails

OwnMesh is tuned for a personal or small-team control plane, not a public file
hosting service:

- Cloudflare currently includes 100,000 Worker requests/day and 10 ms CPU per
  request on Workers Free; D1 Free includes 5 million rows read/day and 100,000
  rows written/day. Check the live [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
  and [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/) before
  a larger deployment.
- Device and transfer rooms use the Durable Objects WebSocket Hibernation API,
  so an idle connected Agent does not keep a JavaScript isolate billed as active.
  Cloudflare bills incoming WebSocket messages at a 20:1 ratio for DO request
  billing; see [Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/).
- Transfer payloads are end-to-end encrypted and relayed as bounded WebSocket
  frames; they are not written to D1 or Durable Object storage. A 5 GiB transfer
  uses about 81,920 64-KiB data frames plus acknowledgements (roughly 8,200 DO
  billable requests at Cloudflare's current 20:1 message ratio, before retries).
  Repeated multi-gigabyte transfers should use Workers Paid and be monitored.
- The Worker applies per-IP budgets through `AUTH_RATE_LIMITER` (60/minute)
  and `MCP_RATE_LIMITER` (120/minute). Lockdown and device containment use
  `EMERGENCY_RATE_LIMITER` (60/minute). Verified break-glass requests reach
  the coordinator even when rate limits are saturated. The coordinator
  verifies the signature and checks the nonce before acting.

Monitor Worker errors/CPU, Durable Object requests/duration, and D1 row reads
and writes in the Cloudflare dashboard. A `429` from OwnMesh means the caller
should honor `Retry-After`; a Cloudflare 1027/1102 means the account or CPU limit
was reached.

Operation admission does not run `COUNT(*)`: migration 0019 maintains an exact
per-tenant counter transactionally. Retention is leased and limited to three
index-backed batches of 128 rows, and a 25-second MCP wait performs at most two
additional authoritative operation reads. A recognized D1 runtime outage
returns sanitized HTTP 503 with `Retry-After: 60`.

### D1 write budget and plan-F cutover (Issue #224)

MCP operation, audit, and OAuth traffic share one account-level D1 write
budget (Free: 100,000 rows/day). Past ~5,000 tool calls/day, enable the
tenant operation room so operation rows leave the D1 budget:

1. Deploy with the `OPERATION_ROOM` binding, the `v3` DO migration, and the
   cron trigger above. `OWNMESH_OPERATION_STORE` stays unset (D1 authority).
2. Run at least 24h and compare D1 Analytics rows-written against the
   per-statement baseline (`renderD1BaselineReport`, fixed fingerprints).
3. Set the flag: `wrangler secret put OWNMESH_OPERATION_STORE` is not
   needed — it is a plain var: `"OWNMESH_OPERATION_STORE": "device_do"`.
   Without a cutover cursor this changes nothing (safe to deploy first).
4. Cut one tenant over (UTC ISO time):
   `wrangler d1 execute DB --command "INSERT INTO operation_store_cutover
   (tenant_id, cutover_at) VALUES ('<tenant>', '<iso>') ON CONFLICT(tenant_id)
   DO UPDATE SET cutover_at = excluded.cutover_at"`.
   After cutover, successful room misses can fall back to pre-cutover D1
   rows. Transfers and local metadata receipts keep D1 authority. A failed
   authority lookup rejects the request. To restore D1 authority, set
   `cutover_at = 'd1'`. OperationRoom rows stay in the room.
5. Watch `/health/ready` (`auth_write_ready`, `budget_mode`,
   `budget_reset_at`, `lockdown_active`) and the MCP `OWNMESH_QUOTA_*` errors. `auth_only`
   means D1 writes are exhausted: MCP fails fast and OAuth answers 503
   `temporarily_unavailable` + `Retry-After` until the UTC-midnight reset.
   Force a mode manually with `"OWNMESH_DEGRADED_MODE":
   "read_only" | "auth_only"` (unset = probe-driven).

Expected structure (30% auth reserve; projections pending Gate-1 baseline): D1-default ~3,700–5,800 calls/day,
`device_do` ~30,000+/day with D1 holding auth only. Past ~100k calls/day
(Workers request budget) move to Paid. See ADR 0021 for the full matrix.

Persistent Workers observability is deliberately off by default. To opt in
inside your own Cloudflare account, set `observability.enabled` to `true`, keep
`logs.invocation_logs` disabled so OAuth callback query strings are not stored,
and choose a bounded `head_sampling_rate` such as `0.1`. Do not log request
bodies, authorization/cookie headers, device credentials, operation arguments,
or file/command results.

- **D1 Worker API**: https://developers.cloudflare.com/d1/worker-api/
- **DO WebSocket hibernation**: https://developers.cloudflare.com/durable-objects/best-practices/websockets/
- **Hibernation example**: https://developers.cloudflare.com/durable-objects/examples/websocket-hibernation-server/
- **Wrangler configuration**: https://developers.cloudflare.com/workers/wrangler/configuration/

## OAuth & device endpoints (server contract)

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/oauth-authorization-server` | RFC 8414 metadata (includes `device_authorization_endpoint`) |
| `GET /.well-known/oauth-protected-resource` | RFC 9728 metadata for the canonical `/mcp` resource |
| `GET /.well-known/oauth-protected-resource/mcp` | RFC 9728 metadata for the `/mcp` resource identifier |
| `POST /oauth/register` | Dynamic Client Registration; exact ChatGPT public callbacks are stateless, all other clients require tenant authentication; `redirect_uri` match (HTTPS exact; loopback port-flexible) |
| `GET\|POST /oauth/authorize` | Authenticated principal + explicit consent + auth code + PKCE S256 + RFC 8707 `resource` (must be canonical `/mcp`) |
| `POST /oauth/token` | `authorization_code`, `refresh_token` (rotation + reuse detection, audience-preserving), `urn:ietf:params:oauth:grant-type:device_code`; token requests carry the same `resource` |
| `POST /oauth/revoke` | Token revoke |
| `POST /oauth/device_authorization` | RFC 8628 device code issue |
| `GET\|POST /oauth/device` | User verification / approve page |
| `POST /v1/devices/enroll` | Device enrollment and challenge |
| `POST /v1/devices/enroll/proof` | Challenge signature proof |
| `GET /v1/devices` | List devices |
| `POST /v1/devices/revoke` or `DELETE /v1/devices?id=` | Revoke device |
| `GET /agent/connect?device_id=&role=agent\|client` | WebSocket → `DeviceRoom` DO |
| `POST /mcp` | Streamable HTTP and the compact v2 tool catalog. The `/mcp/v2` alias shares the same OAuth resource. |
| `GET\|POST /approve` | Optional recovery/admin approval (human browser auth + one-time CSRF). Binds exact action hash, original `expires_at`, and approver principal into a device-routed `approval.decision` frame. Not required for normal ChatGPT use when device policy allows. |

### Enrollment response shape (for CLI)

```json
{
  "device_id": "dev_...",
  "enrollment_token": "atk_...",
  "expires_in": 300,
  "challenge": {
    "id": "ech_...",
    "nonce": "...",
    "message": "ownmesh-device-challenge:<nonce>:<device_id>",
    "expires_at": "2026-08-06T00:05:00.000Z"
  },
  "connect_path": "/agent/connect"
}
```

Proof body: `{ "device_id", "challenge_id", "signature": "<64-byte ed25519 hex>" }`. The server verifies Ed25519 over the exact challenge message, atomically activates the pending device, and returns a `device_credential`. The CLI stores that credential in its secret store. Send it as `Authorization: Bearer ...` plus an allowed exact `Origin` on `/agent/connect`; pending/revoked devices and wrong roles are rejected.

## Connect ChatGPT

1. In ChatGPT, create a custom MCP app with the canonical `https://<worker>/mcp` URL and choose OAuth. Leave the advanced client fields empty.
2. Sign in with your owner passkey, then review the requested scopes.
3. Set up a device with `ownmesh setup --control-plane-url https://<worker> --quickstart`. On a headless machine add `--device-login --non-interactive --force`.
4. Open `/approve` to review requests that device policy sends for human approval.

The local `ownmeshd` policy engine is the final authority on the device.
See the [incident response runbook](./runbooks/incident-response.md) for lockdown, containment, and audit export.

## Machine endpoints must not require a browser signature

OwnMesh's protocol endpoints are called by programs — ChatGPT's connector, the
CLI, SDKs, and health probes. None of them is a browser. A zone-level rule that
classifies clients by browser signature (Bot Fight Mode, Browser Integrity
Check, a managed WAF rule, or a custom rule matching on User-Agent) can reject a
valid JSON-RPC request with Cloudflare's own **HTTP 403 / Error 1010** before it
reaches the Worker.

That failure is worse than it looks:

- it never appears in Worker logs, because the Worker is never invoked;
- it carries no `WWW-Authenticate` challenge, so the OAuth refresh path cannot
  recover from it;
- a single blocked `initialize` / `tools/list` removes the **entire** tool
  catalog from the client, rather than failing one device operation;
- it looks intermittent, because a client may use different HTTP stacks or
  egress paths for install, refresh, and invocation.

### Diagnose

```bash
python scripts/probe_machine_endpoints.py https://<worker>.workers.dev
```

The probe sends the same anonymous `initialize` and `tools/list` from two
required HTTP stacks (Python `urllib` and curl) under several User-Agents,
plus the deliberately invalid bearer on both stacks, and reports **which
layer answered**. When installed, Python `requests` and Node `fetch`/undici
run as extra acceptance stacks; when absent they are skipped without failing,
so `urllib` + curl remain the portable minimum. It sends no credentials. `--json`
returns a versioned monitoring object with stable categories for DNS, TLS,
connect timeout/retry exhaustion, edge 1010/denial/origin failure, Worker auth
contract, Worker protocol 4xx/5xx, malformed JSON-RPC, and catalog mismatch.
Pass `--expected-catalog-revision <digest>` to compare a release receipt with
the deployment; `--attempts 1..3` bounds transport retries.

- `worker` — the request reached OwnMesh. `worker_auth_contract` on the
  invalid-bearer probe is the correct, recoverable answer.
- `edge` — Cloudflare answered instead (`edge_1010`, `edge_denial`, or
  `edge_origin_failure`). This is the misconfiguration below.
- `transport` — no HTTP response; the category distinguishes DNS/TLS/connect
  timeout and records whether bounded retries were exhausted.

A ready-made manual check for the same thing:

```bash
# Blocked by a browser-signature rule: HTML body containing "Error 1010".
python3 -c 'import urllib.request,json;
req=urllib.request.Request("https://<worker>.workers.dev/mcp",
  data=json.dumps({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}).encode(),
  headers={"content-type":"application/json","accept":"application/json, text/event-stream"});
print(urllib.request.urlopen(req).status)'
```

### Fix (Cloudflare dashboard)

Create a **WAF custom rule** with action **Skip**, scoped to the machine
endpoints only, and skip only the browser-classification products:

| Setting | Value |
|---|---|
| Rule name | `ownmesh machine endpoints` |
| Expression | `(http.request.uri.path eq "/mcp") or (http.request.uri.path eq "/oauth/token") or (http.request.uri.path eq "/oauth/register") or (http.request.uri.path eq "/oauth/revoke") or (http.request.uri.path eq "/oauth/device_authorization") or (starts_with(http.request.uri.path, "/.well-known/oauth-")) or (starts_with(http.request.uri.path, "/v1/devices")) or (http.request.uri.path eq "/agent/connect")` |
| Action | Skip → **Browser Integrity Check**, **Bot Fight Mode / Super Bot Fight Mode**, and any managed WAF rule the probe shows is firing |

Keep everything else on. In particular do **not** skip rate limiting, do not
raise the request-size limits, and do not disable the WAF for the zone:

- OwnMesh's own path-scoped rate limiting and `MAX_REQUEST_BODY_BYTES` bound
  stay in force in the Worker.
- Authentication is unchanged — `tools/call` still fails closed without a valid
  bearer, and discovery is anonymous by design.
- Device policy on the machine remains the final authority either way.

If your zone uses **Cloudflare Access**, exclude the same paths from the Access
application. Access issues an interactive login redirect, which a
machine-to-machine client cannot complete.

### Keep watching it

A zone rule can be re-enabled by a later dashboard change, so treat this as
monitored state rather than a one-time fix. Run the probe from at least two
egress locations on a schedule and alert separately on:

| Signal | Meaning | Action |
|---|---|---|
| edge `403` / Error 1010 | zone rule is classifying clients | restore the skip rule above |
| Worker `401` on discovery | OAuth/bearer problem | check token issuance |
| Worker `5xx` | Worker or binding failure | check deploy and D1 bindings |
| `HTTP 200` with malformed JSON-RPC | protocol regression | check the release |

Example — every five minutes from each of two egress hosts, keeping only the
bounded machine-readable categories (never tokens, bodies, or user content):

```bash
python scripts/probe_machine_endpoints.py "https://<worker>.workers.dev" --json > /tmp/ownmesh-edge-probe.json
# Alert separately on: edge_1010 / edge_denial / edge_origin_failure,
# worker_5xx, malformed_jsonrpc, catalog_digest_mismatch.
# worker_auth_contract on the invalid-bearer probe is the healthy refresh
# contract, not an outage; worker_protocol_4xx on anonymous discovery is an
# OAuth/bearer problem, not an edge rejection.
```

When `requests` or Node 22+ is available the same run additionally covers
those acceptance stacks (`tools/list [requests:*]`, `tools/list [node:*]`);
otherwise verify them once manually from a second egress path before closing
out the fix.

The probe prints Cloudflare's `cf-ray` for every non-Worker answer. Include it
in a Cloudflare support request; it identifies the exact edge decision without
exposing tokens, request bodies, or user content.

## Health check

```bash
curl -s https://<worker>/health | jq .
# expect: status=ok, liveness=true, features includes no-r2-turn, storage=d1 when bound
curl -s https://<worker>/health/ready | jq .
# expect: status=ok only when required schema and bindings are ready (cached for at most 5 seconds)
# plus auth_write_ready=true and budget_mode=normal. auth_only means the D1
# write budget is exhausted: status=not_ready (503) until the UTC-midnight
# reset in budget_reset_at. This is the signal Issue #224 was missing.
curl -s https://<worker>/v1/migrations/status | jq .
```
