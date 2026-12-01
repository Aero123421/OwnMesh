# OwnMesh v2.0.0

OwnMesh v2.0.0 is the first release of the v2 line: a self-hosted capability
runtime that lets MCP clients, people, and automation operate your own
Windows, macOS, and Linux devices through a Cloudflare-only control plane
(Workers, D1, Durable Objects, and optional R2) that you deploy and own.

v2 is a clean break from v1. It has no v1 compatibility shims, no mandatory
central service, and no default telemetry or cloud file relay.

The machine-checked shipped contract is
[`release/SUPPORTED_SURFACES.json`](../release/SUPPORTED_SURFACES.json).
The manifest lists the supported surfaces and open release evidence waivers.
Both the manifest and `ownmesh-release-evidence.json` record
`completeness_claim: false` while the external blockers below remain open.

## Devices and execution

- Per-command OS sandbox enforcement is available on Linux with Landlock
  and seccomp. On macOS and Windows, `ownmesh sandbox doctor` probes Seatbelt
  and Windows restrictions, respectively. It reports the live mechanism,
  tier, and gaps on each platform. `--strict` exits non-zero when enforcement
  is unavailable or untested. A workspace or cwd binding alone does not
  enforce OS sandbox restrictions.
- Policy v2 ships the Developer preset and the `ScopedGrant` and
  `ApprovalChallenge` library primitives. The daemon evaluates v1 grants
  in v2.0.0. Runtime adoption of v2 grants is planned for v2.1.
  Bounded tool grants lift Ask decisions only.
- Hardened execution, filesystem custody, IPC, and the networkless
  privileged broker (Linux systemd, macOS launchd, Windows SCM lifecycle).
- Signed, crash-safe self-update: `ownmesh update` verifies
  `SHA256SUMS.minisig` → `SHA256SUMS` → archive and replaces all five
  binaries atomically with rollback. Network access for updates is off by
  default. `ownmesh-update` also ships `tuf_chain` (TUF root rotation checks)
  and `slot_manager` (A/B release slots) as standalone library primitives;
  they are not yet wired into `ownmesh update`.

## Control plane

- `/mcp/v2` serves a compact 11-tool catalog. The opt-in `ownmesh_admin`
  tool needs the `ownmesh.admin` scope. Sessions that read device output
  cannot then cause side effects.
- Multi-passkey owner accounts, server-side sessions, and a four-language
  sign-in and approval web UI with Web Push (RFC 8291).
- Stolen-device containment (`revoke` or `wipe`) and a lockdown kill-switch
  held in a Durable Object, so it works while D1 is down. Lockdown accepts an
  owner's fresh passkey or an offline Ed25519 break-glass signature.
- A hash-chained audit ledger with sealed NDJSON export and offline
  verification (`ownmesh audit verify`).
- Transfer v2 primitives with signed join tokens and bounded credit windows.
- Outbound approval webhooks (Standard Webhooks, ntfy, Slack, Discord,
  Pushover), encrypted at rest and checked by an SSRF guard.

## CLI and TUI

- New commands: `up`, `cp`, `transfers`, `sandbox doctor`, `notify`,
  `passkey`, `audit verify`, and `tui`.
- The TUI is rewritten on an async Elm-style architecture with compile-time
  i18n catalogs.
- Desktop approval notifications are off by default. They use D-Bus on
  Linux and a verified helper app on macOS. Windows reports notifications as
  unavailable.

## Release and supply chain

- The release SBOMs now reach the published release (#326), and the release
  policy check fails if the SBOM artifact is not downloaded by publish.
- Changes to `docs/release-keys/` run the release-policy and security gates.
- Dependency updates clear every vulnerability that `cargo audit` reports
  and every high-severity `pnpm audit` finding, including
  `ed25519-dalek` 3.0.0, `zip` 9.9.0, `rustls` 0.23.46, `quinn-proto`
  0.11.19, and `wrangler` 4.169.1. See [CHANGELOG.md](../CHANGELOG.md).
- Portable checksums are signed with minisign and carry GitHub build
  provenance.

## Upgrading the control plane

- Apply the D1 migrations through `0027` before you deploy the Worker.
  Migration `0026` adds indexes and the notification and session-taint
  tables. Migration `0027` adds containment, lockdown, audit-chain, and
  token-binding tables.
- The Worker adds the lockdown coordinator and audit ledger Durable Objects.
  The `AUDIT_ARCHIVE` R2 bucket is optional.
- See [deploy-cloudflare.md](./deploy-cloudflare.md#guided-deploy-recommended)
  for the guided deploy and
  [Custom domain](./deploy-cloudflare.md#custom-domain) for serving the
  control plane on your own hostname.

## Platform notes and open blockers

- Windows binaries are not Authenticode-signed, and macOS binaries are not
  notarized. Native OS packages are incomplete (W-SIGN/W-PACKAGING).
- Native broker release receipts for macOS and Windows, and full
  public-route receipts, are incomplete (W-E8-RECEIPTS).
- An automated canary against a published ChatGPT connector needs operator
  infrastructure (W-E10-AUTO).
- An independent security review is not complete (W-EXT-SEC).
- Desktop notifications are not available on Windows.

## Verification

- The release is built from an exact tag SHA that already passed
  `CI / required` and `CI / security-required`.
- The packaged Linux x64 archive runs the MCP, device, filesystem, command,
  session, restart, recovery, and two-agent transfer gates against a local
  workerd before publication.
