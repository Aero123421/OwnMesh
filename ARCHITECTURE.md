# OwnMesh Architecture

OwnMesh is a self-hosted capability runtime that connects AI clients (such as ChatGPT and other MCP clients) to user-owned Windows, macOS, and Linux machines without a vendor-hosted relay or central SaaS.

## High-level topology

```mermaid
flowchart LR
  Client["AI Client\n(ChatGPT / MCP Client)"]
  subgraph CP["Cloudflare Control Plane (User-Owned)"]
    Worker["Cloudflare Workers\n(OAuth 2.1 / Passkey / MCP)"]
    D1["D1 Database\n(Tenants, ACLs, Audit)"]
    DO["Durable Objects\n(DeviceRoom / TransferRoom / OperationRoom /\nLockdownCoordinatorDO / AuditLedgerDO)"]
    R2["R2 Object Storage\n(Optional; Relay Off by Default)"]
    Worker --> D1
    Worker --> DO
    Worker -. optional .-> R2
  end
  subgraph Local["User-Owned Machine"]
    Daemon["ownmeshd\n(Unprivileged User Daemon)"]
    UI["ownmesh CLI / ownmesh-tui\n(Local IPC)"]
    Sandbox["Command Exec & Session Host\n(ownmesh-exec / ownmesh-session-host)"]
    WS["Workspace Custody\n(ownmesh-fs / Policy Engine)"]
    Broker["ownmesh-broker\n(Optional Elevated, Networkless)"]
    Daemon <--> UI
    Daemon --> Sandbox
    Daemon --> WS
    Daemon -. "MAC + Nonce IPC" .-> Broker
  end

  Client <-->|"HTTPS + OAuth 2.1 / MCP"| Worker
  DO <-->|"Authenticated Device WebSocket"| Daemon
```

## Component map

### Rust workspace (`crates/`)

The local runtime ships five binaries backed by shared library crates (MSRV `1.92`, `edition = "2021"`).

#### Binaries & user interfaces

| Crate | Role |
| --- | --- |
| `ownmesh` | Primary command-line interface (setup, doctor, session, update, service, and privileged lifecycle commands) |
| `ownmesh-tui` | Built-in terminal user interface for interactive onboarding, device status, and approvals |
| `ownmeshd` | Unprivileged user-level device agent daemon managing control-plane WebSocket transport, policy evaluation, and local IPC |
| `ownmesh-session-host` | Detached PTY supervisor hosting interactive external CLI sessions |
| `ownmesh-broker` | Optional elevated-privilege broker (networkless by design; executes only explicitly authorized admin operations) |

#### Core domain, protocol & IPC

| Crate | Role |
| --- | --- |
| `ownmesh-domain` | Shared domain types, strongly typed identifiers, and core models |
| `ownmesh-protocol` | Versioned device protocol envelopes, framing, and negotiation |
| `ownmesh-ipc` | Local IPC transport (Unix domain sockets / Windows named pipes) with OS peer-credential attestation |
| `ownmesh-config` | Configuration loading, platform path resolution, privacy defaults, and schema migration |
| `ownmesh-persist` | Durable atomic file persistence primitives |
| `ownmesh-transition-journal` | Owner-only durable intent journal for sidecar controller transitions |

#### Security, identity & policy

| Crate | Role |
| --- | --- |
| `ownmesh-identity` | Device identity keys, OS keychain / credential-store integration, and enrollment proofs |
| `ownmesh-policy` | Local allow/ask/deny policy engine, preset evaluation, and bounded tool grants |
| `ownmesh-broker-client` | Authenticated client protocol (MAC + nonce + replay protection) for communicating with `ownmesh-broker` |
| `ownmesh-client` | Shared CLI client primitives: terminal-safe sanitization of untrusted text, a redirect-free HTTP client with bounded body reads, and human duration parsing |

#### Execution, filesystem, sessions & transfer

| Crate | Role |
| --- | --- |
| `ownmesh-exec` | Structured argv command execution (no shell interpolation) and prepared executable custody |
| `ownmesh-fs` | Descriptor-rooted workspace path custody, symlink/junction defense, and bounded directory paging |
| `ownmesh-session` | Session lifecycle, I/O framing, and client coordination with `ownmesh-session-host` |
| `ownmesh-logs` | Bounded local log querying and secret redaction |
| `ownmesh-transfer` | Authenticated, resumable machine-to-machine file transfer |

#### Updates & diagnostics

| Crate | Role |
| --- | --- |
| `ownmesh-update` | Fail-closed signed release verification (`minisign` → `SHA256SUMS` → assets, channel/prerelease binding, ≤5 exact-host redirects) and atomic multi-binary upgrades. Also ships two library modules not yet wired into `ownmesh update`: `tuf_chain` (TUF §5.2–5.5 Ed25519 multi-root rotation with freeze/rollback checks) and `slot_manager` (A/B release slots: trial → committed after 120 s healthy, rollback and quarantine after 3 failed trial boots) |
| `ownmesh-net` | Edge resilience for the Agent connection: `CalibratedClock` (monotonic control-plane time from `Date` / `server_time_ms` / `pong.t`), proxy resolution with `NO_PROXY` and HTTP `CONNECT`, and additive enterprise CA bundles |
| `ownmesh-diagnostics` | Read-only health checks (`ownmesh doctor`) and redacted support bundle generation |
| `ownmesh-notify` | Opt-in, fail-open desktop approval notifications with closed-template content (Linux D-Bus, bundled macOS helper; Windows reports unavailable) |

### Cloudflare control plane & shared schemas (`packages/`, `spec-bundle/`)

| Path | Role |
| --- | --- |
| `packages/control-plane` | User-deployed Cloudflare Worker (`src/index.ts`) providing OAuth 2.1 + PKCE, Dynamic Client Registration, WebAuthn Passkey owner login/approvals, MCP endpoint, and rate limiting |
| `packages/control-plane/migrations` | Cloudflare D1 SQLite schema migrations (tenants, device registry, workspace ACLs, audit metadata) |
| Durable Objects (`DeviceRoom`, `TransferRoom`, `OperationRoom`) | SQLite-backed, hibernation-friendly rooms for device WebSocket routing, resumable transfer coordination, and tenant-sharded durable operation logs |
| `LockdownCoordinatorDO` | Global lockdown kill-switch whose Durable Object storage is the only authority for the lockdown record, so a trigger (owner passkey or offline Ed25519 break-glass) works while D1 is down |
| `AuditLedgerDO` | Single global, append-only hash-chained ledger for security events (containment, wipe acks, lockdown, break-glass) with HMAC-sealed NDJSON export, a standalone verifier, best-effort D1 checkpoints, and optional `AUDIT_ARCHIVE` R2 archiving |
| `packages/ownmesh-schema` | Shared TypeScript schema definitions and contract validation tests |
| `spec-bundle/schemas` | Language-neutral JSON Schemas and catalogs shared across Rust and TypeScript |

## Security boundaries

OwnMesh enforces explicit trust boundaries (see [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md) for the full STRIDE analysis):

1. **Client ↔ Control Plane (HTTPS + OAuth 2.1):** External AI clients authenticate with short-lived, scoped OAuth tokens. Sensitive owner actions (approvals, policy changes, unlock) require a fresh WebAuthn Passkey assertion bound to the exact operation and payload hash.
2. **Control Plane ↔ Local Daemon (Device WebSocket):** `ownmeshd` maintains an authenticated outbound connection to its `DeviceRoom` Durable Object. Local policy on the device is the final authorization authority; prompt-injected tool arguments cannot bypass local `ask`/`deny` rules.
3. **Local IPC (`ownmesh` / `ownmesh-tui` ↔ `ownmeshd`):** Verified using OS-attested peer credentials plus a server-issued per-client credential. A same-user local socket never substitutes for human passkey presence on sensitive actions.
4. **Privileged Broker (`ownmeshd` ↔ `ownmesh-broker`):** `ownmeshd` always runs unprivileged. The optional `ownmesh-broker` has **no network access** and accepts only authenticated local requests protected by MAC, nonce, expiry, and replay caches.
5. **Workspace Custody vs. OS Sandbox:** `ownmesh-fs` enforces descriptor-rooted path resolution inside approved workspaces, and `ownmesh-exec` avoids shell invocation while pinning prepared executable custody. Workspace/`cwd` bindings are not an OS sandbox for third-party child processes; pair with OS isolation when confining untrusted child tools.
6. **Memory Safety & `unsafe` Containment:** The Rust workspace sets `unsafe_code = "forbid"`. Only four platform-binding crates opt out (`ownmesh-ipc`, `ownmesh-fs`, `ownmesh-broker`, `ownmesh-exec`), each confining `unsafe` to documented OS-API modules; any new exception requires an ADR.
7. **Privacy & Supply-Chain Integrity:** Telemetry, cloud file relay (R2), and automatic update checks are **off by default**. Release archives ship with `minisign` signatures, SHA-256 checksums, CycloneDX 1.5 SBOMs, and GitHub build provenance attestations.
