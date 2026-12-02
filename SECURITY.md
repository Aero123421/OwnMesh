# Security Policy

## Supported versions

| Version | Supported | Notes |
| --- | --- | --- |
| `main` | Yes | Security fixes land here first |
| Latest `2.x` tag | Yes | Receives security fixes in the next signed release |
| Older `2.x` tags | No | Upgrade to the latest `2.x` release |
| `1.x` tags | No | v2 is a clean break; upgrade to the latest `2.x` release |
| Pre-release / experimental branches | Best effort | Upgrade to a stable release for production use |

OwnMesh grants high capability to connected clients (optional Full Access and elevated broker operations). Treat supply-chain integrity, authentication, policy enforcement, and local IPC boundaries as part of the security surface.

## Reporting a vulnerability

**Do not** open a public GitHub issue, pull request, or discussion for security-sensitive reports.

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/Aero123421/OwnMesh/security/advisories/new) on this repository. This is the only private reporting channel; OwnMesh has no security email address.

Include as much of the following as you can:

- Affected component (CLI, `ownmeshd`, `ownmesh-broker`, control plane, MCP, session, installer, …)
- OwnMesh version (`ownmesh --version`) or git commit SHA
- Operating system and architecture
- Reproduction steps or a minimal proof-of-concept (non-destructive preferred)
- Impact assessment (auth bypass, privilege escalation, data exposure, RCE, …)
- Any known mitigations or suggested patches

## Response & coordinated disclosure

OwnMesh is maintained by a single maintainer ([@Aero123421](https://github.com/Aero123421)). Responses are best effort; there is no guaranteed response or fix time.

- **Acknowledgement and triage:** The maintainer acknowledges reports and shares a severity assessment in the advisory thread as soon as practical.
- **Coordinated disclosure:** Please keep the report private until a fix is released or you and the maintainer agree on a disclosure date in the advisory thread. Critical issues are prioritized.
- **Credit:** With your permission, the maintainer credits you in the security advisory and release notes.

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
- Only the `developer` access preset uses host OS sandboxing: live enforcement currently ships on **Linux** (Landlock + seccomp), while **macOS** (Seatbelt profile generator only, `EnforcementTier::Unavailable`) and **Windows** (tier definitions only, `host_active_tier() == None`) are diagnostic-only until native spawn enforcement ships. When the host can enforce the profile (verify with `ownmesh sandbox doctor`), `developer` auto-runs vetted developer commands confined to the workspace; on hosts without active enforcement, or for non-vetted commands, commands require approval and are not OS-sandboxed. `workspace_only` and `recommended` refuse command execution; `full_user_access`, `full_access`, and `custom` run commands without an OS sandbox.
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
