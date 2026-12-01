# OwnMesh v2.0.1

OwnMesh v2.0.1 is a security, durability, interoperability, cross-OS, and
supply-chain hotfix release on the v2.0 line.

The machine-checked shipped contract is
[`release/SUPPORTED_SURFACES.json`](../release/SUPPORTED_SURFACES.json). Both
the manifest and `ownmesh-release-evidence.json` record
`completeness_claim: false` while external release waivers (Authenticode, Apple
notarization, native packages, macOS/Windows native broker receipts, automated
external ChatGPT canaries, and an independent security review) remain open.

## Security & Trust Boundaries

- **OAuth Refresh Receipt Cryptography & Atomic Device-Code Redemption**:
  Refresh rotation receipts now derive their AES-256-GCM key through
  `HKDF-SHA256` (`info = "ownmesh/refresh-receipt/v1"`), mathematically
  separated from the indexed `old_refresh_token_hash` column, with AAD binding
  (`old_refresh_token_hash|refresh_family|client_id|principal_id`) and
  CAS-guarded inserts. Device-code consumption, token issuance, and audit
  logging now commit in one atomic D1 batch.
- **Unified Public MCP v2 Surface**: Both `/mcp` and `/mcp/v2` now serve the
  compact 11-tool MCP v2 catalog (plus opt-in `ownmesh_admin` under
  `ownmesh.admin`), removing the legacy 53-tool bypass. Taint tracking is bound
  to the OAuth grant across refreshes and session headers, `ownmesh_exec:cancel`
  is taint-gated, and untrusted `structuredContent` is stripped.
- **Daemon Workspace & Transfer Policy Gates**: `workspace.{add,update,remove}`
  and device-to-device transfer source/destination handlers now evaluate local
  policy, refuse `ws_default`/duplicate overwrites and `ProtectedTrees` roots,
  block credential-like files at both ends, and refuse execution traps
  (including `.git` gitdir files such as `sub/.git`).
- **Git, Seccomp, Environment & AppArmor Hardening**:
  - `ownmesh-fs` and Developer auto-run `git` preflight repository configs to
    reject `filter.*`, `include*`, `gpg.*`, `log.showSignature`, symlinked
    configs, and submodules; `cat` is removed from auto-run; `--help` is
    blocked; 11 safe git config overrides are enforced in sandboxed launches;
    and read grants can no longer lift sensitive-location prompts.
  - Linux seccomp denies `clone3` (`ENOSYS`), namespace-creating `clone` flags
    (`EPERM`), and non-TCP `SOCK_STREAM` protocols (`SCTP`/`MPTCP`) in
    `LoopbackProxy`; `env_sanitize` expands its caller-supplied denylist.
  - AppArmor profiles fix `ownmeshd` credential read-deny filenames, block
    workload writes to `~/.local/bin/ownmesh*` and `~/.config/systemd/user`, and
    narrow `ownmesh-broker`'s `approved` child profile to deny broker secret
    reads while keeping `/var/lib/ownmesh/broker/private/staged/` executable.

## Containment, Recovery & Cloudflare Durability

- **Remote Wipe & Lockdown Convergence**: Remote wipe persists `wiped.flag`,
  sends an Ed25519-signed `POST /v1/devices/:id/wipe-ack`
  (`ownmesh.wipe-ack/v2`), erases local keys, sessions, transfers, journals, and
  credentials, and enforces exit `78` before opening IPC on restart. Control
  plane lockdown updates in-memory daemon lockdown immediately, and
  `daemon.reload_transport` reloads transport after `ownmesh unlock` or
  `ownmesh device enroll`.
- **Session & Broker Reliability**: Fixed `TransitionKind::Terminate` crash
  recovery, capped review replay pages at `12 KiB` within the `64 KiB` replay
  budget, fixed `pty_host` UTF-8 char-boundary truncation, replaced 1-byte
  Broker v2 reads with bounded buffered reads, switched broker secrets to
  `OsRng` 256-bit and Ed25519 `verify_strict`, and expanded log redaction for
  OwnMesh token prefixes and PEM blocks.
- **Durable Objects, D1 & DoS Protection**:
  - `LockdownCoordinatorDO` adds 128-key chunked deletes, serialized
    `trigger`/`lift`, a widened propagation cutoff with `revocation_epoch`
    advancement, and in-flight `lockdownState()` coalescing.
  - Public endpoints enforce strict IP rate limits independent of spoofed
    headers, emergency containment uses a dedicated `EMERGENCY_RATE_LIMITER`
    with verified Break-Glass priority, expired OAuth codes are swept, and D1
    migrations `0028` and `0029` add retention and query indexes.
  - `DeviceRoom` drains expired pending work in bounded batches, persists
    `seqOut` after `reconcileAgentPending()`, enforces `cancel_requested`
    terminal-only transitions, gates `/ws` tombstones behind internal auth, and
    propagates `DeviceAuthLease.revoke()` storage errors; `DeviceOperationLog`
    uses cursor-paginated pruning with guaranteed alarm rescheduling;
    `HybridOperationStore` fails closed on post-cutover DO read errors; and
    `AuditLedgerDO` isolates tenant chains and keeps partial exports read-only.

## Interoperability, Cross-OS, UX & Supply Chain

- **MCP Interop & CORS**: Added MCP `2025-06-18` and `2025-11-25` protocol
  negotiation and header validation, `/.well-known/oauth-protected-resource/mcp/v2`,
  Gemini-compatible schemas (with omitted `workspace_id` cleanly translated for
  unbound Full Access paths and `diagnose`), opt-in CORS via
  `OWNMESH_ALLOWED_ORIGINS`, and updated `integrations/` and
  `spec-bundle/schemas/mcp-tool-catalog.json`.
- **Cross-OS & CLI/TUI/Web UX**: Added `openat2` `EPERM` fallback for standard
  containers, case-insensitive Windows `strip_root`, Windows Protected DACL
  keystore custody (`create_unlock_once`) and `.old.<pid>` live `.exe`
  replacement/rollback, macOS `rustix::process::geteuid()`, IPv6 literal
  dialing, `ownmesh notify add webhook --url-stdin/--url-file`/TTY prompt,
  `ownmesh up --json` fixes, 16-passkey LRU recovery, localized HTML error
  recovery pages on `/approve` and `/login`, TUI `.UTF-8` locale suffix
  stripping, and [`docs/runbooks/incident-response.md`](runbooks/incident-response.md).
- **CI, SBOM & Supply Chain**: Closed the `scripts/ci/plan.py` mixed-path
  fail-closed bypass, hardened `verify_ruleset.py`, enabled blocking `hygiene`,
  `cargo audit --deny unsound --deny yanked` (`rustix` 1.1.6, `tokio` 1.54.1,
  `chacha20` 0.10.2), and `cargo deny`, replaced `cdxgen --no-install-deps`
  with lockfile-backed CycloneDX 1.5 SBOM generation and fail-closed validation,
  and attested `dist/minisign.pub`.

## Known Scope Deferred to v2.1

- Policy v2 (`ScopedGrant` / `ApprovalChallenge`) runtime wiring (library
  primitives ship; daemon still evaluates v1 grants).
- TUF `targets.json` verification and A/B slot wiring into `ownmesh update`.
- macOS Seatbelt and Windows Tier 0–3 per-command OS sandbox launch wiring
  (`ownmesh sandbox doctor` probes them; enforced per-command sandbox is Linux
  Landlock+seccomp today).
- Owner-signed remote approval verification, domain-separated challenge signing
  cutover, and multi-key rotation for `SESSION_SECRET` / VAPID / Break-Glass.

## Upgrading

- **Control Plane**: Apply append-only D1 migrations (`0028_oauth_retention_indexes.sql`
  and `0029_cp_v2_perf_indexes.sql`) and redeploy the Worker via
  `pnpm --filter @ownmesh/control-plane exec wrangler d1 migrations apply ownmesh --remote`
  and `wrangler deploy`.
- **Devices**: Run `ownmesh update` (or reinstall from the signed release
  archives verified against `SHA256SUMS.minisig` and `docs/release-keys/minisign.pub`).
