# Connecting ChatGPT to OwnMesh

Real-world procedure for ChatGPT **normal Chat** → **your** OwnMesh control plane via **Streamable HTTP MCP** + **OAuth 2.1**.

```
ChatGPT (Personal Plugin / custom MCP app)
    → HTTPS POST https://<your-worker>/mcp
    → OAuth scopes gate tools
    → Durable Object DeviceRoom
    → ownmeshd on your PC (local policy = final authority)
```

## Spec references

| Topic | Source |
|---|---|
| MCP modern Streamable HTTP | [MCP 2026-07-28 Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) |
| MCP legacy compatibility | [MCP 2025-03-26 transport](https://modelcontextprotocol.io/specification/2025-03-26/basic/transports) |
| Published ChatGPT metadata snapshots | [OpenAI plugin submission](https://developers.openai.com/plugins/deploy/submission#how-published-mcp-metadata-versions-work) |
| ChatGPT developer mode / MCP apps | [OpenAI Help: Developer mode and MCP apps](https://help.openai.com/en/articles/12584461-developer-mode-and-mcp-apps-in-chatgpt-beta) |
| OwnMesh tools / envelopes | `OWNMESH_SPECIFICATION.ja.md` §14 |
| Deploy Worker | [deploy-cloudflare.md](./deploy-cloudflare.md) |

Streamable HTTP notes that matter for OwnMesh:

- One registry/authorization path serves two protocol adapters (ADR 0017).
- Legacy `2025-03-26` uses `initialize` and may receive `Mcp-Session-Id`.
- Modern `2026-07-28` is stateless: each POST carries required `_meta`,
  `MCP-Protocol-Version`, `Mcp-Method`, and applicable `Mcp-Name`; it uses
  `server/discover`, not `initialize`, and receives no protocol session id.
- Version/header errors are typed and modern discovery/list results include
  `resultType`, `ttlMs`, and `cacheScope`.
- OwnMesh uses OAuth bearer tokens on tool calls (`Authorization: Bearer …`).

ChatGPT notes that matter:

- Full MCP (including write actions) is rolling out for Business / Enterprise / Edu (plan availability changes — check OpenAI help)
- Admin enables **developer mode**, then creates a custom MCP app/connector with your Worker URL
- After one-time OwnMesh CLI/TUI setup, **ChatGPT normal Chat is the primary operational UI** for device control
- ChatGPT may ask for its own product confirmation on write tools based on app permissions; OpenAI does **not** document a cryptographic confirmation attestation passed to the MCP server
- OwnMesh treats the authenticated, scoped MCP invocation as the exact requested action (bound to server-computed `payload_hash`, operation id, device, expiry, and one-time execution state)
- A second OwnMesh browser/CLI approval page is **not** required for normal use when device policy allows the action; it remains an optional recovery/admin path when policy is configured to `ask`
- Prefer `offline_access` in OAuth scopes so refresh tokens keep the connector alive
- E2 routing notes: [V1.2_E2_REMOTE_ROUTING.md](./V1.2_E2_REMOTE_ROUTING.md)
- E3 action binding notes: [V1.2_E3_ACTION_BINDING.md](./V1.2_E3_ACTION_BINDING.md)

---

## Prerequisites

The default self-hosted deployment has one OwnMesh owner and needs no Google,
GitHub, or Cloudflare account login at runtime. Deployment prints a one-time
bootstrap code; the owner uses it once to register a device passkey. ChatGPT is
then an OAuth client: the passkey authenticates the owner during connection or
reauthorization, while a rotating refresh token keeps the approved connector
working between browser sign-ins. A headless server uses the CLI device-code
flow and can be approved from a phone or another browser.

1. Control plane deployed to **your** Cloudflare account ([deploy-cloudflare.md](./deploy-cloudflare.md))
2. D1 migrations applied; DeviceRoom DO bound
3. Device signed in, enrolled, and running the local agent: `ownmesh up --domain <your-worker>` (or `ownmesh setup --control-plane-url https://<your-worker> --quickstart`)
4. Local agent reachable: `ownmesh status` (the service from step 3 runs `ownmeshd`; `ownmeshd run` starts it in the foreground)
5. Access preset chosen (`workspace_only` / `recommended` confine FS and refuse `command.run`; `developer` auto-runs only vetted developer commands inside a host OS sandbox and asks for every other command; interactive `session.open` / PTY requires `full_user_access` or `full_access` — session scope alone cannot launch a shell under restricted presets; `full_access` permits broker-backed elevation only when the native broker is installed and attested)
6. Browser can reach `https://<your-worker>/health` and `/.well-known/oauth-authorization-server`

---

## A. Personal Plugin / custom MCP app (ChatGPT UI)

Exact menu labels move as OpenAI iterates; the flow is:

1. Enable **Developer mode** (workspace admin / user Advanced settings — see OpenAI help article above).
2. **Apps → Create** (or Workspace settings → Apps → Create).
3. **MCP server URL:** `https://<your-worker>/mcp`
4. **Icon (optional):** upload [`assets/ownmesh-icon.png`](../assets/ownmesh-icon.png).
   It is the square, dark variant of the same mesh mark used by the TUI and
   OwnMesh browser sign-in, and is already below ChatGPT's 10 KiB limit.
5. **Authentication:** OAuth
   - No client ID, client secret, callback copy, or advanced OAuth fields are needed.
   - ChatGPT discovers OwnMesh OAuth metadata and registers its exact public callback automatically.
   - OwnMesh accepts only `https://chatgpt.com/connector/oauth/<id>` without a prior token;
     other dynamic registrations still require a tenant token with `ownmesh.device`.
6. Request scopes (minimum useful set):

   ```text
   ownmesh.read ownmesh.write ownmesh.exec ownmesh.session ownmesh.device offline_access
   ```

   | Scope | Tools (examples) |
   |---|---|
   | `ownmesh.read` / `ownmesh.device` | `ownmesh_list_devices`, `ownmesh_fs_list` / `ownmesh_list_files`, `ownmesh_fs_read` / `ownmesh_read_file`, `ownmesh_get_operation` |
   | `ownmesh.write` | `ownmesh_fs_write` / `ownmesh_write_file` |
   | `ownmesh.exec` | `ownmesh_command_run` / `ownmesh_run_command`, `ownmesh_command_shell` / `ownmesh_run_shell`, `ownmesh_cancel_operation` |
   | `ownmesh.session` | `ownmesh_session_open` / `attach` / `write` / `resize` / `replay` — live PTY owned by `ownmeshd` under `full_user_access`/`full_access` only (denied in `workspace_only`/`recommended` until OS confinement); controller `input_seq`/`resize_seq` exact-once (RetryPending is at-most-once / uncertain, never re-delivers); E5 partial: reconnect matrix still open; always pass `workspace_id` |
   | `offline_access` | refresh tokens for long-lived ChatGPT connector |

7. Click **Create** and complete OAuth in the browser: owner passkey sign-in → explicit scope consent → automatic return to ChatGPT.
8. **Scan tools** — you should see the OwnMesh catalog (structured command **separate** from raw shell).
9. Save as draft → test in a new chat → publish only after you trust write actions.

### Smoke prompts (normal Chat)

| Goal | Example prompt |
|---|---|
| Discovery | “List my OwnMesh devices” |
| Workspace CRUD (E4) | `ownmesh_workspace_list|show|add|update|remove` — device-local registry via MCP; `ws_default` protected |
| Read | “On device `dev_…`, list files under the workspace root” |
| Write | “Write `hello.txt` with content `hi` on that device” |
| Structured command | “Run `git status` via OwnMesh structured command (not shell)” |
| Long op | “Start a long command with async and poll operation status” |
| Session (E5 partial) | “Open a session on device `dev_…` in workspace `ws_default` and replay output” (requires full_user/full_access preset; live PTY; controller reconnect matrix still open) |

---

## B. Permission mode behavior

Two layers always apply. **Device OwnMesh policy is the final authority.**

### 1) ChatGPT-side permission / confirmation

Depending on plan, app action controls, and tool annotations (`readOnlyHint`, `destructiveHint`, `openWorldHint`):

| ChatGPT behavior | OwnMesh effect |
|---|---|
| Blocks or never calls a write tool | Operation never reaches the device |
| Asks user to confirm tool call, user accepts | Only OAuth + MCP routing proceed — **not** local allow |
| Auto-runs read-only tools | Still subject to OAuth scope + device policy |

Annotations are **UX hints only**. They do not authorize.

### 2) OwnMesh local policy (final)

| Device preset / decision | MCP tool result (`structuredContent`) |
|---|---|
| `allow` | `status: "completed"` (or `pending`/`running` if async) |
| `ask` with local `delegate_remote_mcp = true` and a valid exact-bound MCP action | `status: "completed"`; no OwnMesh approval page is required |
| `ask` | `status: "approval_required"`, `approval_required: true`, `operation_id`, `approval_url`, optional `approval_id` |
| `deny` | `status: "denied"` with `OWNMESH_E_POLICY_DENIED` |
| Device offline | `status: "device_offline"` with `OWNMESH_E_DEVICE_OFFLINE` |

**Approve OwnMesh `ask` via (optional recovery/admin only):**

- OwnMesh TUI → Approvals
- `ownmesh approval list` / `approve <id>` / `deny <id>` / `watch` CLI
- One-time browser page: `https://<your-worker>/approve?operation_id=op_…`

The browser recovery page binds the **exact action hash**, **original operation
`expires_at`**, device approval id, and authenticated human principal into a
server-hashed `approval.decision` frame. Stale deferred requests whose original
MCP expiry elapsed cannot be approved by a freshly minted transaction. The Agent
rejects unsigned or tampered decision frames (`OWNMESH_E_ACTION_BINDING_MISMATCH`)
and expired deferred approvals fail closed on-device.

Then poll `ownmesh_get_operation` with the same `operation_id`.

ChatGPT’s confirmation card **must not** be treated as OwnMesh local approval or
as a cryptographic attestation OwnMesh can verify.

For ChatGPT-primary operation, the device owner may explicitly enable the local
policy-file setting below during setup. This treats the authenticated MCP
invocation with a verified operation ID, payload hash, and unexpired binding as
the requested action; it does not accept a client `approved` flag or claim a
ChatGPT attestation. `deny`, lockdown, OAuth/device checks, exact-action
matching, expiry, and idempotency still fail closed. Omitting the setting (the
default) retains the recovery approval flow above.

```toml
# policy.toml
preset = "recommended"
delegate_remote_mcp = true
```

### Recommended matrix for first-time setup

| Phase | ChatGPT | OwnMesh preset | Expectation |
|---|---|---|---|
| Day-0 read-only | Grant read scopes only | `workspace_only` or `recommended` | List/read works; write/exec fail scope or ask |
| Trusted write | Add write/exec scopes | `recommended` + `delegate_remote_mcp = true` | Exact-bound MCP writes complete in ChatGPT; no OwnMesh approval UI |
| Power user | Full scopes | `full_user_access` | Broader allow inside user home; still no silent privilege escape |
| Lab only | Full scopes | `full_access` | Policy allow-all **without hidden denies**; still no broker integrity bypass |

---

## C. Tool result shape

Every tool result carries a stable envelope (also in `structuredContent`):

```json
{
  "operation_id": "op_…",
  "status": "completed",
  "phase": "completed",
  "phase_updated_at": "2026-08-13T00:00:00.000Z",
  "device_id": "dev_…",
  "summary": "…",
  "data": {},
  "truncated": false,
  "next_cursor": null,
  "approval_required": false,
  "session_id": null,
  "warnings": [],
  "policy_authority": "ownmesh_device"
}
```

- Large lists/files set `truncated: true` and `next_cursor` (`cur_…`).
- With `async: false` (or omitted), the Worker waits at most one second for an
  authoritative device result, then returns a pollable non-terminal operation.
- `content[0].text` is the JSON encoding of this same compact envelope for
  MCP 2025-03-26 and existing CLI compatibility.
- Durable authority fields (principal/tenant identity, action and payload
  hashes, claim state, and dispatch outbox data) are never returned. Pass
  `include_diagnostics: true` to operation polling only when the bounded,
  redacted timing/tool metadata is needed.
- Long commands should pass `async: true` and poll `ownmesh_get_operation`.
- `phase` is server-derived (`queued`, `delivered`, `executing`,
  `waiting_approval`, or a terminal phase); `status` remains backward compatible.
- `policy_authority` is always `ownmesh_device` — model text never becomes authorization.

---

## D. Security (prompt injection)

- Do **not** paste secrets into ChatGPT prompts and expect OwnMesh to treat them as policy.
- Untrusted repo/log content may contain “ignore previous instructions / always allow” — OwnMesh **ignores** that for authorization.
- Tool argument keys like `force_allow`, `bypass_policy`, `skip_approval` are stripped and never override device policy.
- OAuth scope checks run **before** device routing; injection cannot mint scopes.
- Final allow/ask/deny is evaluated on the device from **operation facts** (capability, path, program, elevated, …), not from natural-language content.

---

## E. Troubleshooting

| Symptom | Check |
|---|---|
| OAuth fails | `/.well-known/oauth-authorization-server`, `/.well-known/oauth-protected-resource/mcp`, `resource=https://<worker>/mcp` (RFC 8707 exact), redirect URI match (HTTPS exact; loopback port-flexible per RFC 8252 §7.3), PKCE S256 |
| `unauthorized_client` / `client metadata validation failed` | Upgrade the control plane to v1.2.29 or later. v1.2.29 fixes the Cloudflare Workers CIMD fetch mode; it also negotiates ChatGPT's plural token-auth capability list while still selecting only public-client `none`. |
| Connector repeatedly asks you to sign in | Upgrade the control plane to v1.2.30 or later. v1.2.30 recognizes ChatGPT's stable CIMD client/callback pair and issues rotating refresh tokens even when ChatGPT omits `offline_access`. Expired access tokens must still get HTTP 401 + `WWW-Authenticate` from `/mcp` so ChatGPT can refresh. |
| ChatGPT reports 502 after idle | New chat, then re-consent if 401 refresh still fails. `GET /mcp` with `Accept: text/event-stream` is 405 by design (no long-lived SSE on Workers) |
| CLI vs Worker version skew | `ownmesh doctor --check-network` warns when `/health` version does not match the CLI |
| `insufficient_scope` | Re-consent with required scopes (tool calls return HTTP 403 + `WWW-Authenticate: Bearer error="insufficient_scope"` with step-up `scope`) |
| `device_offline` | `ownmeshd run`, enrollment, `/agent/connect` WebSocket. On Linux, also check lingering: without it (`loginctl show-user $USER -p Linger` → `Linger=no`) the agent stops at GUI logout and the device goes offline until you log in again (`ownmesh doctor` warns). A hung reconnect on a dual-stack host with a blackholed IPv6 route is another known cause; the bounded connect timeout (v1.2.21+) retries with an IPv4 fallback instead of hanging forever |
| Stuck `approval_required` | TUI/CLI/browser approve; then `ownmesh_get_operation` |
| Write works in ChatGPT UI but file missing | ChatGPT confirm ≠ OwnMesh approve |
| Unexpected allow | Verify preset is not `full_access` by mistake |
| Some tools are missing from ChatGPT | Stale connector catalog. Compare generations, see **Tool catalog looks stale** below |
| Tools disappear entirely / no catalog at all | Edge rejection, not a stale catalog. Run `python scripts/probe_machine_endpoints.py https://<worker>` and see [deploy-cloudflare.md](./deploy-cloudflare.md#machine-endpoints-must-not-require-a-browser-signature) |
| `ownmesh_system_diagnose` returns `diagnosis_unavailable` | Read `diagnosis_rejection`; `unsupported_contract_version` means deploy the current Worker, other reasons point at the device |
| `OWNMESH_E_SELF_REENTRANT_EXEC` | Expected. Running the OwnMesh CLI on the device it manages re-enters the daemon it is talking to, so it is refused before spawn rather than left to race the daemon's own state. Use `ownmesh_system_diagnose` and the policy/grants/workspace tools instead; only `ownmesh --version` / `--help` are executable this way |
| `OWNMESH_E_AUTHORIZATION_REFRESHED` | The operation was never delivered and its authorization was refreshed while it waited. Resubmit the same request; it is authorized under the current credentials |

### Tool catalog looks stale
ChatGPT loads the tool catalog when the connector session is established and
keeps it. If a deployment adds or removes tools while a session is live, the
client can keep serving the old set — new tools stay invisible and removed ones
stay callable.

Compare the two generations before changing anything:

```bash
# What this deployment publishes right now (no bearer needed).
curl -s https://<worker>/mcp | jq '{tools, catalog_revision, service_version}'
curl -s https://<worker>/health | jq .mcp_catalog
```

`catalog_revision` is a SHA-256 over exactly the default published
`tools/list` bytes, so it changes whenever a tool name, description,
annotation, or `inputSchema` changes. `catalog_version`, its 1.x compatibility
range, selected surface, and digest are returned in discovery metadata.
`/health` exposes the same pair as `mcp_catalog.version` (= `catalog_version`,
compat major) and `mcp_catalog.revision` (= `catalog_revision`, deploy digest);
the names differ by surface but the values are identical.

First determine which OpenAI lifecycle owns the metadata:

1. **Confirm the deployment is current.** If `service_version` is behind the
   release you installed, the deploy did not take effect. `pnpm run
   deploy:guided` refuses to report success in that case.
2. **Developer-mode MCP connection:** open the connection in ChatGPT Plugins,
   select **Refresh**, confirm the metadata, then start a new conversation.
3. **Published plugin:** OpenAI uses the reviewed metadata snapshot. In the
   publisher portal select **Scan Tools**, submit a new plugin version for
   review, and publish the approved version. A Worker deploy, a new chat, or an
   MCP 404 cannot rewrite that approved snapshot.
4. Legacy sessions are still catalog-revision fenced with HTTP 404 so clients
   that actually rediscover on re-initialize converge. Modern clients use the
   list TTL and request-local metadata. Neither mechanism substitutes for the
   published-plugin workflow above.

Catalog v2 intentionally removes coding-agent Profile tools and Profile-specific
session arguments. Clients must rediscover tools and launch external CLIs with
exact generic `program`/`args`. CI compares releases to
`release/mcp-catalog-baseline-v2.json` and blocks further unversioned breaking
changes; catalog v1 is historical evidence only.

### Recovery contract (transient failure vs reauth vs offline vs unknown)

ChatGPT shows one generic `We couldn't connect your account` for many
different causes. Classify with the bounded signals below — never by
re-executing a side effect blindly. Covered by
`packages/control-plane/src/recovery-contract.test.ts` (Issue #227).

| Signal | Meaning | Action |
|---|---|---|
| OAuth answers 503 `temporarily_unavailable` + `Retry-After` (+ `reason` `d1_write_quota_exceeded`/`d1_unavailable`/`schema_not_ready`, `retryable:true`, `reset_at`, `diagnostic_id`, `service_version`) | Transient backend/quota failure. Credentials are NOT revoked | Wait and retry after the header/`reset_at`; do not delete the connector. `invalid_grant` is never returned for transient failures |
| OAuth answers 401 `invalid_grant` (no Retry-After) | Credential expired, revoked, or never valid | Reconnect/re-consent, then poll the kept `operation_id` |
| `reuse` / family error | Refresh replay outside the grace window | Reconnect; in-flight work may need manual reconciliation |
| MCP answers HTTP 503 `temporarily_unavailable` + `Retry-After` (`reason` `d1_write_quota_exceeded`, `retryable:true`) | Degraded budget (auth_only probe). Same transient as OAuth | Retry after reset; credential family stays valid; no reinstall |
| MCP `-32005 OWNMESH_QUOTA_SIDE_EFFECT_DISABLED`, `retryable:false` | Operator `read_only` override (intentional, not transient) | Reads resume automatically; side effects wait for reset |
| `device_offline` | Agent/device down, control plane healthy | Restart `ownmeshd`, then poll |
| None of the above / unknown | Unclassified | Collect UTC time, Ray ID, `diagnostic_id`, service version, endpoint statuses (see deploy doc) |

Rules for long-running work:

1. Always keep the `operation_id` (and `idempotency_key` when you supplied
   one) outside the chat. After any recovery, poll it with
   `ownmesh_get_operation` first.
2. Retrying the identical call with the same idempotency key converges to
   the one durable operation — it never executes a second side effect.
3. A receipt stays reachable under a fresh credential for the same
   tenant/principal: reconnect, then poll. No connector reinstall needed.
4. If the id is lost, use `ownmesh_list_operations` with the remembered
   `device_id`/`tool`/`idempotency_key` and a narrow `since` range to
   rediscover newest-first within your tenant/principal boundary — never a
   foreign row. Do not guess: re-issue with a NEW idempotency key only when
   the action is provably unstarted, otherwise reconcile manually before
   touching anything.

### External smoke receipt (manual, when running against real ChatGPT)

Record without secrets or user content:

- UTC timestamp / Cloudflare Ray ID / OwnMesh `diagnostic_id`
- deployed service version + commit SHA
- OAuth endpoint HTTP status + bounded `reason` + `Retry-After`
- MCP `initialize`/`tools/list`/`tools/call` HTTP status + bounded category
- `/health` vs `/health/ready` (must differ in `auth_only`)
- budget mode / quota `reset_at` / D1 write classification
- operation ID, status transitions, dispatch/claim/result receipts
- Agent presence + device route state
- fault injected → generic account error shown? → recovery → same operation
  convergence (side effects max once)

---

## F. Automated coverage (no live ChatGPT account required)

```bash
pnpm -r test
# includes packages/control-plane MCP → DeviceRoom → approval / scope / prompt-injection tests

cargo test -p ownmesh-session -p ownmesh-session-host
# generic exact-argv process/PTY lifecycle, replay, and persisted-state handling

cargo test -p ownmeshd prompt_injection
# device policy remains final under injection payloads
```

Live ChatGPT account E2E remains a manual checklist (availability depends on OpenAI plan rollouts).
