# OwnMesh v2.0.4

OwnMesh v2.0.4 is a security, reliability, and supply-chain hardening release on
the v2.0 line covering all P1–P3 findings from the v2.0.3 security and code
audit across `ownmeshd`, the Cloudflare Workers Control Plane, CI/Release
supply-chain gates, and public documentation.

The machine-checked shipped contract is
[`release/SUPPORTED_SURFACES.json`](../release/SUPPORTED_SURFACES.json). Both
the manifest and `ownmesh-release-evidence.json` record
`completeness_claim: false` while external release waivers (Authenticode, Apple
notarization, native packages, macOS/Windows native broker receipts, automated
external ChatGPT canaries, and an independent security review) remain open.

## Local Daemon Hardening (#439)

- **Approval Write-Budget Headroom & Startup Quarantine (F-01)**:
  - Enforced the 64 KiB per-entry budget (with a 2 KiB pending headroom: 63,488 B
    max for `pending` records) and 4 MiB total file budget *before* persisting
    `approvals.json`, preventing oversized writes from leaving the daemon unable
    to restart or wedged on deny/approve transitions.
  - Compacted oversized decided approval results (with fallback to `None` for
    borderline legacy records) and quarantined legacy oversized/headroom-band
    entries on startup into `approvals.quarantined.json` using
    `atomic_write_without_backup`.
- **Complete Live Wipe Teardown & Single State Inventory (F-02)**:
  - Centralized all `state_dir` artefact paths (13 files, 6 directories including
    `session-supervisor`, `session-transitions`, `reviews`, `transfers`, and
    `approvals.quarantined.json`) in `runtime::state_inventory`.
  - Replaced principal-filtered session teardown on live wipe with unconditional
    embedded host termination and existing-supervisor-only sidecar teardown
    (never spawning a new sidecar) before erasing persisted state.

## Control Plane Atomicity, Recovery & MCP v2 Hardening (#440)

- **Atomic OAuth Token Issuance/Rotation + Audit (F-03)**:
  - Folded `audit_events` insertion and tenant audit quota enforcement into the
    single transactional D1 batch in `redeemAuthCode()` and `rotateRefresh()`,
    eliminating post-commit audit failures that previously left orphan tokens or
    consumed grants.
- **Transient D1 Outage vs. Daily Quota `Retry-After` (F-04)**:
  - Distinguished `quota_exceeded` (next UTC midnight) from transient D1 outages
    via a bounded 15-second retry window (clamped to 1s on sub-second/just-elapsed
    finite resets, keeping retries inside the 60s refresh receipt window) and
    exposed `budget_source` in `/health/ready`.
- **MCP v2 Post-Validation Tainting & Exact Idempotent Replay (F-05, F-06)**:
  - Deferred untrusted-read tainting until after argument, workspace, path,
    scope, and device validation passes (still strictly before claim/dispatch) so
    invalid inputs with zero dispatches never taint the OAuth grant.
  - Permitted exact canonical idempotent retries of already-dispatched operations
    on tainted grants with zero new device dispatches, while keeping drifted
    payloads, new keys, undispatched `pending` outbox rows, and `workspace_add`
    D1 reservations fail-closed.
- **Public `role=client` WebSocket Read Roundtrip (F-07)**:
  - Persisted an authoritative backing `mcp_operations` row (with active-pending
    collision checks, `operation_id` conflict rejection, and non-bricking
    conflict/quota error handling) before dispatching `role=client` WebSocket
    reads so returning Agent results bind, commit via CAS, and reach the client
    cleanly while forged/unknown operations stay rejected.

## Supply Chain, Licensing & Documentation Honesty (#441)

- **Blocking Dependency Audits in CI & Release (O-01)**:
  - Wired `cargo audit --deny unsound --deny yanked`, `cargo deny --locked check
    licenses bans sources`, and `pnpm audit --audit-level=high` into CI
    (`dependency-audit` aggregated into `CI / security-required`) and Release
    (`dependency-audit-release` required before `publish`).
  - Resolved high-severity transitive advisory `GHSA-37g9-w4hg-h9qr` (`ws` under
    `wrangler > miniflare`) via `pnpm.overrides` (`ws >= 8.23.0`).
- **Third-Party License Notices (O-02)**:
  - Added deterministic LF-normalized `scripts/generate_third_party_notices.py`,
    updated `ownmesh-update` and both installers to allow
    `THIRD_PARTY_NOTICES.txt`, and bundled + checksum-signed
    `THIRD_PARTY_NOTICES.txt` in all five portable archives and release assets.
- **Strict Offline CycloneDX 1.5 SBOM Validation (O-03)**:
  - Hardened `scripts/verify_sbom.py` to validate component `type` enums, unique
    `bom-ref`s, list-typed `dependsOn`, dangling dependency references, and
    nested `metadata.component.components`.
- **Documentation & Surface Contract Honesty (D-01–D-04)**:
  - Aligned `release/SUPPORTED_SURFACES.json`, `SECURITY.md`, `docs/ROADMAP.md`,
    `docs/SECURITY_REVIEW_CHECKLIST.md`, `docs/deploy-cloudflare.md`,
    `README.md`, `README.ja.md`, and client guides on transfer `send`/export
    approval-hold gating, Linux-only live OS sandbox enforcement vs.
    diagnostic-only macOS/Windows probing, bounded Cloudflare D1/DO remote MCP
    result residency (up to 256 KB, 7-day retention + 30-day tombstone), and
    canonical MCP v2 tool names.

## Upgrading

- **Control Plane**: No new D1 migrations since v2.0.1. Redeploy the Worker to
  advertise `SERVICE_VERSION = "2.0.4"` via `pnpm --filter @ownmesh/control-plane exec wrangler deploy`.
- **Devices**: Run `ownmesh update` (or reinstall from the signed release
  archives verified against `SHA256SUMS.minisig` and `docs/release-keys/minisign.pub`).
