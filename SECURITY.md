# Security Policy

## Supported versions

| Version | Supported | Notes |
| --- | --- | --- |
| `main` | Yes | Security fixes land here first |
| Latest released `1.x` tag | Yes | Receives security patches and signed releases |
| Older `1.x` tags | No | Upgrade to the latest `1.x` release |
| Pre-release / experimental branches | Best effort | No SLA; upgrade to a stable release for production use |

OwnMesh grants high capability to connected clients (optional Full Access and elevated broker operations). Treat supply-chain integrity, authentication, policy enforcement, and local IPC boundaries as part of the security surface.

## Reporting a vulnerability

**Do not** open a public GitHub issue, pull request, or discussion for security-sensitive reports.

Please report vulnerabilities privately through either of these channels:

1. **GitHub Security Advisories (preferred):** [Report a vulnerability privately](https://github.com/Aero123421/OwnMesh/security/advisories/new) directly on this repository.
2. **Private security email:** Send details to [security@ownmesh.dev](mailto:security@ownmesh.dev).

Include as much of the following as you can:

- Affected component (CLI, `ownmeshd`, `ownmesh-broker`, control plane, MCP, session, installer, …)
- OwnMesh version (`ownmesh --version`) or git commit SHA
- Operating system and architecture
- Reproduction steps or a minimal proof-of-concept (non-destructive preferred)
- Impact assessment (auth bypass, privilege escalation, data exposure, RCE, …)
- Any known mitigations or suggested patches

## Response SLA & coordinated disclosure

- **Acknowledgement:** We will acknowledge receipt of your report within **72 hours**.
- **Triage & updates:** We will provide an initial severity assessment and keep you updated on remediation progress at least every 14 days while a fix is in development.
- **90-day coordinated disclosure:** We follow a **90-day coordinated disclosure policy** from the date of report receipt. We work to ship a verified fix and publish a GitHub Security Advisory within 90 days (or sooner for critical issues). If a fix requires additional time due to upstream or platform dependencies, we will request a mutually agreed extension before the 90-day window expires.
- **Credit:** With your permission, we will credit you in the security advisory and release notes.

## Scope (high priority)

Reports in these areas are especially valuable:

- OAuth / token handling (theft, confusion, open redirect, PKCE bypass)
- Device enrollment, impersonation, or replay of device protocol messages
- Local IPC ACL / peer-credential bypass
- Privileged broker authorization or network exposure
- Path traversal, symlink/junction races, shell injection
- Policy engine bypass (unexpected allow under restrictive presets)
- Secret leakage in logs, support bundles, MCP results, or crash reports
- Supply-chain issues in release artifacts (signing, SBOM, provenance)

## Out of scope (typical)

- Denial of service requiring unrealistic local resources
- Issues only present with intentionally misconfigured Full Access **and** compromised local OS user (report still welcome if OwnMesh amplifies impact)
- Vulnerabilities wholly inside third-party CLIs launched as generic processes, unless OwnMesh violates the exact program/args, process-control, I/O, credential, policy, approval, or audit boundary it promises
- Social engineering of the human operator

## Hardening defaults

- Telemetry and cloud file relay are **off** by default
- Secrets belong in the OS keychain / secure store, never in `config.toml` or git
- The privileged broker is **networkless** by design
- OwnMesh authorizes launching and controlling an external process/session. It does not interpret or authorize vendor-internal tool calls made by that child.
- A workspace or `cwd` binding constrains OwnMesh path resolution; it is **not** an operating-system sandbox for a spawned process.
- Release signing, SBOM, and provenance approach is recorded in [`docs/adr/0001-release-signing-sbom-provenance.md`](./docs/adr/0001-release-signing-sbom-provenance.md)

Thank you for helping keep OwnMesh and its users safe.

## Release signing (minisign)

OwnMesh portable release checksums are signed with minisign.

| Field | Value |
| --- | --- |
| Public key | [`docs/release-keys/minisign.pub`](./docs/release-keys/minisign.pub) |
| Key ID | `C596813EFB0946A4` |
| Fingerprint (SHA-256 of decoded public-key blob) | `1450496b7af985f57466b4b5f0b9c985d6c3e96ed66ee2cebb4f5a94ba5775d9` |

**Installer trust:** `ownmesh-installer.sh` and `ownmesh-installer.ps1` verify `SHA256SUMS.minisig` only against the key embedded in the installer. A `minisign.pub` published beside release assets is never consulted. `OWNMESH_MINISIGN_PUB` is an explicit operator override for offline mirrors; only the exact public key on line 2 of that file is used. `scripts/check_release_quality.py` fails CI if either installer's embedded key drifts from `docs/release-keys/minisign.pub`.

**Rotation:** Announce a new key ID and fingerprint in this file and the next release notes, commit only the new public key, and update the `MINISIGN_SECRET_KEY` repository secret. Never commit private keys. Historical public keys remain documented for at least one release train so older artifacts stay verifiable.

Consumers should verify in order: `SHA256SUMS.minisig` → `SHA256SUMS` → individual assets. The `ownmesh update` client embeds the tracked public key and enforces this order fail-closed.
