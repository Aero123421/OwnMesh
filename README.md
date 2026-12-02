<div align="center">

# OwnMesh

**Self-hosted MCP capability runtime for your Windows, macOS, and Linux machines — powered by your own Cloudflare account.**

[![CI](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Release](https://img.shields.io/github/v/release/Aero123421/OwnMesh)](https://github.com/Aero123421/OwnMesh/releases/latest)
[![MSRV: 1.92](https://img.shields.io/badge/MSRV-1.92-orange.svg)](./rust-toolchain.toml)

English | [日本語](./README.ja.md)

[Architecture](#architecture) · [Capabilities](#capabilities) · [Quickstart](#quickstart) · [Security](#security-model) · [Release Assurance](#release-assurance-and-what-is-still-open) · [Docs](#documentation)

</div>

---

OwnMesh lets MCP-capable AI clients (such as ChatGPT, Claude, Perplexity, or any Streamable HTTP MCP client), humans, and automation operate your Windows, macOS, and Linux machines through a **Cloudflare-only control plane** you deploy into your own account. An open-source Rust agent (`ownmeshd`) runs on each device. There is **no vendor-hosted service, no telemetry, and no default cloud file relay**.

OwnMesh is **not** an AI orchestrator or a remote desktop. The local agent always runs as your normal user; optional privileged work is isolated in a separate broker process (`ownmesh-broker`) with no network access.

## Architecture

```mermaid
flowchart LR
  Client["AI Client / Operator\n(MCP / OAuth 2.1 / Passkey)"]
  CP["Cloudflare Control Plane\n(Workers / D1 / DO / R2*)"]
  Local["Local ownmeshd\n(Policy / Workspace / Audit)"]
  Broker["ownmesh-broker\n(Optional, Networkless)"]

  Client <-->|"HTTPS + OAuth 2.1 / Passkey"| CP
  CP <-->|"Authenticated Device WS"| Local
  Local -. "Local IPC (MAC + Nonce)" .-> Broker
```

*\*Cloud file relay (R2) and vendor telemetry are off by default, and local IPC / `ownmesh logs query` stay on-device; normal remote MCP reads and command outputs (up to 256 KB) traverse and are retained in your own Cloudflare D1/DO operation store (7-day retention + 30-day tombstone). See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the full crate and security-boundary map.*

## Capabilities

| Area | What OwnMesh ships |
| --- | --- |
| **Compact MCP v2 Catalog (`/mcp`)** | 11 core tools (`ownmesh_inspect`, `ownmesh_fs_read`, `ownmesh_fs_write`, `ownmesh_fs_delete`, `ownmesh_git_read`, `ownmesh_exec`, `ownmesh_session_control`, `ownmesh_copy`, `ownmesh_artifact`, `ownmesh_ops_read`, `ownmesh_query`) plus opt-in `ownmesh_admin`. Streamable HTTP with OAuth 2.1, PKCE `S256`, RFC 8707 `resource` binding, and dynamic client registration. |
| **Policy & Passkey Presence** | Workspace-scoped `allow` / `ask` / `deny` rules with exact action binding and idempotency. Sensitive operations (approvals, policy edits, unlock, containment) require a fresh passkey step-up bound to that exact action. |
| **Prompt-Injection Defenses** | Untrusted output spotlighting, OAuth grant-level taint tracking, and gated cross-device or client export boundaries. |
| **Host Sandboxing & Audit** | Live OS sandbox enforcement on **Linux** (Landlock + seccomp) for the `developer` preset, with `ownmesh sandbox doctor` reporting actual tier and gaps (macOS Seatbelt profile generation and Windows tier definitions are currently diagnostic-only / not runtime-enforced), plus rotating hash-chained `audit.jsonl` logs verified offline with `ownmesh audit verify`. |
| **Emergency Containment** | Durable Object global lockdown kill-switch (with offline Ed25519 break-glass), remote device `revoke` / `wipe` with signed acknowledgement, and an operator [incident response runbook](./docs/runbooks/incident-response.md). |
| **Multi-Device Operator UX** | CLI + built-in TUI (`ownmesh`), 4-language Web Auth UI and TUI (`en-US`, `ja-JP`, `zh-Hans`, `ru-RU`), and opt-in desktop approval notifications (`ownmesh notify`; Linux / macOS, Windows reports unavailable). |
| **Honest State Contract** | What the UI reports is what was verified; the shipped CLI surface is machine-checked in [`release/SUPPORTED_SURFACES.json`](./release/SUPPORTED_SURFACES.json). |

## Quickstart

### Prerequisites

- **Control plane deployment:** [Node.js](https://nodejs.org/) `>= 22.6`, `pnpm` (`9.15.0` via Corepack), and a [Cloudflare](https://dash.cloudflare.com/) account.
- **Local device:** Linux, macOS, or Windows (pre-built signed binaries via installer, or Rust `1.92` if building from source).

### 1. Install OwnMesh on your machine

**Linux or macOS:**

```bash
curl -fsSL https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.sh | sh
```

**Windows PowerShell:**

```powershell
$p="$env:TEMP\ownmesh-installer.ps1"; Invoke-WebRequest https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.ps1 -OutFile $p; powershell -NoProfile -ExecutionPolicy Bypass -File $p
```

Both installers verify the release minisign signature and SHA-256 checksums before touching your system. After initial install, updates are one command on every platform:

```bash
ownmesh update
```

`ownmesh update` re-verifies the signed release chain, drains sessions, replaces all five binaries atomically, restarts your service, verifies the new versions, and rolls back on failure (`ownmesh update status` shows progress).

<details>
<summary>Manual signature verification, package managers, and installer guarantees</summary>

- **macOS / Linux `minisign` bootstrap:** On macOS the one-liner uses Homebrew to fetch `minisign` for signature verification (install `minisign` yourself or point `OWNMESH_MINISIGN` at an existing binary to skip that). On Linux a pinned, hash-checked `minisign` is bootstrapped when none is present.
- **Verify by hand:** Download the installer alongside `SHA256SUMS` and `SHA256SUMS.minisig`, verify both, then run it. Take the public key from a repository clone — never from the release being verified, since a release cannot vouch for itself: [`docs/release-keys/minisign.pub`](./docs/release-keys/minisign.pub), key ID `C596813EFB0946A4`.
- **Package managers:** OwnMesh ships signed release archives and these install scripts; there are no Homebrew, WinGet, or Scoop packages yet (releases attach a rendered `ownmesh.rb` formula file, but there is no Homebrew tap). If a package manager (such as Nix or a custom package) owns the install, `ownmesh update` refuses to rewrite it: update through that package manager or download a signed archive from GitHub Releases.
- **Installer hardening:** The installers trust only the public key embedded in them, refuse HTTPS downgrades on redirects, and refuse to install an older version over a newer one unless you set `OWNMESH_ALLOW_DOWNGRADE=1`.

</details>

### 2. Deploy your control plane

Clone the repository and run the guided Cloudflare deploy:

```bash
git clone https://github.com/Aero123421/OwnMesh.git
cd OwnMesh/packages/control-plane
corepack enable
pnpm install --frozen-lockfile
pnpm run deploy:guided
```

The guided deploy creates or reuses D1, applies migrations, deploys the Worker, provisions secrets, and prints the owner-login URL, the MCP URL (`https://<your-worker>/mcp`), and the exact `ownmesh setup` command for the next step. Note on data residency: vendor telemetry and R2 cloud file relay are **off** by default and local IPC / `ownmesh logs query` never leave the device; normal remote MCP file reads and command outputs (bounded up to 256 KB) traverse and are retained in **your own** Cloudflare D1/Durable Object operation store for replay/idempotency (bounded 7-day retention + 30-day tombstone).

See [`docs/deploy-cloudflare.md`](./docs/deploy-cloudflare.md), [`docs/chatgpt-connection.md`](./docs/chatgpt-connection.md), and [`docs/mcp-clients.md`](./docs/mcp-clients.md) for client onboarding.

### 3. Connect a machine

Run preflight and sandbox probing, write configuration, and enroll the device in one command:

```bash
ownmesh up --domain your-worker.example
```

- **Desktop TUI:** Launch `ownmesh` and choose **Finish setup**.
- **Scripted installs:** Add `--non-interactive` (fails closed instead of prompting).
- **SSH / headless servers:** Prints a URL and short code to approve on another device:

```bash
ownmesh setup --control-plane-url https://your-worker.example --quickstart --device-login --non-interactive --force
```

### 4. Verify

Read-only diagnostics (changes nothing). Add `--check-network` to also probe the control plane's `/health`, or run `ownmesh sandbox doctor` for detailed host sandbox status:

```bash
ownmesh doctor --json
```

<details>
<summary>Corporate networks (outbound HTTP proxy &amp; private CA)</summary>

The device agent's control-plane connection honors an outbound HTTP proxy and extra enterprise root CAs. Configure them in `config.toml`, or leave them unset and use the environment (`HTTPS_PROXY` / `ALL_PROXY` with `NO_PROXY`, and `OWNMESH_CA_BUNDLE` / `SSL_CERT_FILE`):

```toml
[network]
proxy_url = "http://proxy.corp.example:3128"
ca_bundle_path = "/etc/ssl/certs/corp-root.pem"
```

Extra CAs are added to the platform roots, never substituted for them. Put proxy credentials in `HTTPS_PROXY` for the service, not in `config.toml`; a proxy that answers `407` is reported as `OWNMESH_E_PROXY_AUTH`. The agent also measures control-plane time, so a host clock that is minutes off does not break request expiry checks.

</details>

## Generic external CLI sessions

OwnMesh intentionally ships no first-class coding-agent profiles or vendor-specific adapters. Launch any external CLI through the generic session surface by supplying its exact executable and argument vector:

```bash
ownmesh session open dev_example --idempotency-key session-001 -- my-tool --mode batch
```

The MCP equivalent is `ownmesh_session_control` with `action: "open"`, `program: "my-tool"`, and `args: ["--mode", "batch"]`. OwnMesh authorizes and audits launching and controlling that process/session; it does not interpret or authorize tools that the external CLI invokes internally. `workspace_id` and `cwd` select path resolution context but are not an operating-system sandbox. Use OS isolation when the child process itself must be confined.

## Security model

- **Self-hosted ownership:** You own the Cloudflare control plane. There is no mandatory central service.
- **Privacy-first defaults:** Telemetry, cloud file relay (R2), automatic update checks, and notifications are all **off by default**. Local IPC and `ownmesh logs query` never leave the device; remote MCP reads and command outputs (up to 256 KB) pass through and are stored only in your own Cloudflare D1/DO operation store for replay/idempotency (7-day retention + 30-day tombstone).
- **OS-backed credentials:** Secrets live in the OS credential store, never in `config.toml`.
- **Typed admin & human presence:** Admin actions are typed operations, never generic method/parameter passthrough. A same-user local socket never counts as human presence.
- **Least privilege with optional broker:** `ownmeshd` always runs as your normal user. The optional privileged broker has no network access and is installed separately:

```bash
sudo ownmesh privileged install && ownmesh service install
```

*(On Windows, run the first command in an Administrator PowerShell, then the second as your normal user.)*

- **Emergency containment:** Global lockdown (`LockdownCoordinatorDO` + offline Ed25519 break-glass), remote device `revoke`/`wipe`, and offline-verifiable hash-chained audit logs (`ownmesh audit verify`). See [`docs/runbooks/incident-response.md`](./docs/runbooks/incident-response.md).
- **Transparent policy:** Full Access has no hidden hard deny. Whichever policy preset or rule set you choose applies its documented `allow` / `ask` / `deny` behavior.

## Release assurance, and what is still open

Releases ship as portable archives for **Windows x64**, **macOS arm64/x64**, and **Linux musl arm64/x64**, each with SHA-256 checksums, a mandatory minisign signature, lockfile-backed CycloneDX 1.5 SBOMs, and GitHub build provenance.

| Area | Verified today | Still open (not claimed as proven) |
| --- | --- | --- |
| **Privileged broker** | Networkless lifecycle implemented on Linux, macOS, and Windows; Linux native root receipt recorded | macOS/Windows native root receipts and full MCP → agent → broker end-to-end receipt |
| **MCP clients** | ChatGPT CIMD/OAuth/passkey/refresh/MCP and standard OAuth 2.1 + PKCE `S256` clients covered by local reproducible suites | Live vendor receipts (all clients remain `unverified` or `experimental` in [`docs/client-compatibility.md`](./docs/client-compatibility.md)) and automated external canaries |
| **Packaging & OS signing** | Signed portable archives + verified shell/PowerShell installers | Authenticode, Apple notarization, MSI/NSIS, native macOS packages, and Homebrew/WinGet/Scoop taps |
| **External assurance** | In-repo threat model, security checklist, and CI security gates | Independent third-party security review |

## Development

Rust `1.92`, Node `>= 22.6`, and `pnpm 9.15.0` are pinned by the repository. Run canonical CI suites locally via `scripts/ci/run.py` (definitions live in [`scripts/ci/suites.toml`](./scripts/ci/suites.toml)), or run `just check` when `just` is installed:

```bash
python3 scripts/ci/run.py --list
python3 scripts/ci/run.py rust-linux
python3 scripts/ci/run.py rust-linux-stateful
python3 scripts/ci/run.py typescript
```

<details>
<summary>Full local cargo and pnpm quality gate commands</summary>

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --all-targets --locked --exclude ownmesh-session-host --exclude ownmeshd
# ownmeshd and ownmesh-session-host share process/OS state: run them serially.
cargo test -p ownmeshd --locked -- --test-threads=1
cargo test -p ownmesh-session-host --all-targets --locked -- --test-threads=1
pnpm install --frozen-lockfile
pnpm -r test
pnpm -r typecheck
pnpm -r lint
```

</details>

See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for setup and PR expectations.

## Documentation

| Category | Documents |
| --- | --- |
| **Getting started & clients** | [Onboarding & service setup](./docs/onboarding.md) · [Cloudflare deployment](./docs/deploy-cloudflare.md) · [ChatGPT connection](./docs/chatgpt-connection.md) · [Other MCP clients](./docs/mcp-clients.md) · [Client compatibility matrix](./docs/client-compatibility.md) |
| **Architecture & releases** | [Architecture](./ARCHITECTURE.md) · [v2.0.4 Release Notes](./docs/RELEASE_NOTES_v2.0.4.md) · [Changelog](./CHANGELOG.md) · [Supported surface manifest](./release/SUPPORTED_SURFACES.json) · [Roadmap](./docs/ROADMAP.md) |
| **Security & operations** | [Threat model](./docs/THREAT_MODEL.md) · [Security policy](./SECURITY.md) · [Incident response runbook](./docs/runbooks/incident-response.md) |
| **Community & governance** | [Japanese README](./README.ja.md) · [Contributing](./CONTRIBUTING.md) · [Support](./SUPPORT.md) · [Governance](./GOVERNANCE.md) · [Maintainers](./MAINTAINERS.md) |

## License

Apache License 2.0 — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
