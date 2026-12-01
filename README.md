# OwnMesh

[![CI](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Aero123421/OwnMesh/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Release](https://img.shields.io/github/v/release/Aero123421/OwnMesh)](https://github.com/Aero123421/OwnMesh/releases/latest)
[![MSRV: 1.92](https://img.shields.io/badge/MSRV-1.92-orange.svg)](./rust-toolchain.toml)

OwnMesh lets AI clients such as ChatGPT use your Windows, macOS, and Linux
machines. It is self-hosted end to end: an open-source agent runs on each
device, and the control plane is a Cloudflare Worker you deploy into your own
Cloudflare account. There is no vendor-hosted service, no telemetry, and no
phone-home.

OwnMesh is not an AI orchestrator or a remote desktop. The local agent runs as
your normal user; privileged work is opt-in and handled by a separate broker
process with no network access.

## Architecture

```mermaid
flowchart LR
  Client["AI Client\n(ChatGPT / MCP)"]
  CP["Cloudflare Control Plane\n(Workers / D1 / DO / R2*)"]
  Local["Local ownmeshd\n(Policy / Workspace Custody)"]
  Broker["ownmesh-broker\n(Optional, Networkless)"]

  Client <-->|"HTTPS + OAuth 2.1 / Passkey"| CP
  CP <-->|"Authenticated Device WS"| Local
  Local -. "Local IPC (MAC + Nonce)" .-> Broker
```

*\*Cloud file relay (R2) is off by default; files, command output, and logs stay local unless explicitly transferred. See [`ARCHITECTURE.md`](./ARCHITECTURE.md) for the full crate and security-boundary map.*

## What you get

- **ChatGPT as a client, out of the box.** OwnMesh exposes an MCP endpoint
  with OAuth, dynamic client registration, and passkey login for the owner.
- **Multi-device operation.** Enroll devices from the CLI or the built-in
  terminal UI, then run commands, read and write approved paths, query logs,
  open interactive sessions, and transfer files between machines.
- **A policy you control.** Every request passes your allow/ask/deny rules.
  Sensitive actions (approvals, policy changes, unlock) additionally require a
  fresh passkey decision bound to exactly that operation.
- **Honest state everywhere.** What the UI reports is what was verified; the
  shipped CLI surface is machine-checked in
  [`release/SUPPORTED_SURFACES.json`](./release/SUPPORTED_SURFACES.json).

## Quickstart

### Prerequisites

- **Control plane deployment:** [Node.js](https://nodejs.org/) `>= 22.6`, `pnpm` (`9.15.0` via Corepack), and a [Cloudflare](https://dash.cloudflare.com/) account.
- **Local device:** Linux, macOS, or Windows (pre-built signed binaries via installer, or Rust `1.92` if building from source).

### 1. Install OwnMesh on your machine

Linux or macOS:

```bash
curl -fsSL https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.sh | sh
```

Windows PowerShell:

```powershell
$p="$env:TEMP\ownmesh-installer.ps1"; Invoke-WebRequest https://github.com/Aero123421/OwnMesh/releases/latest/download/ownmesh-installer.ps1 -OutFile $p; powershell -NoProfile -ExecutionPolicy Bypass -File $p
```

Both installers verify the release signature and checksums before they touch
your system. On macOS the one-liner uses Homebrew to fetch `minisign` for the
signature check (install `minisign` yourself, or point `OWNMESH_MINISIGN` at
an existing binary, to skip that). On Linux a pinned, hash-checked `minisign`
is bootstrapped when none is present.

Prefer to verify by hand? Download the installer together with `SHA256SUMS`
and `SHA256SUMS.minisig`, check the signature and checksum, then run it. Take
the public key from a repository clone — not from the release you are
verifying, since a release cannot vouch for itself:
[`docs/release-keys/minisign.pub`](./docs/release-keys/minisign.pub), key ID
`C596813EFB0946A4`.

After the first install, updates are one command on every platform:

```bash
ownmesh update
```

It re-verifies the signed release chain, drains sessions, replaces all five
binaries atomically, restarts your service, verifies the new versions, and
rolls back if anything fails. `ownmesh update status` shows progress.
OwnMesh ships signed release archives and these install scripts; there are no
Homebrew, WinGet, or Scoop packages yet (releases attach a rendered `ownmesh.rb`
formula file, but there is no Homebrew tap). If a package manager (for
example Nix, or one you packaged yourself) owns the install, `ownmesh update`
refuses to rewrite it: update through that package manager, or download a
signed release archive from GitHub Releases.

The installers trust only the public key embedded in them, refuse HTTPS
downgrades on redirects, and refuse to install an older version over a newer
one unless you set `OWNMESH_ALLOW_DOWNGRADE=1`.

### 2. Deploy your control plane

Clone the repository and run the guided Cloudflare deploy (requires `Node >=22.6` and `pnpm`):

```bash
git clone https://github.com/Aero123421/OwnMesh.git
cd OwnMesh/packages/control-plane
corepack enable
pnpm install --frozen-lockfile
pnpm run deploy:guided
```

The guided deploy creates or reuses D1, applies migrations, deploys the
Worker, provisions secrets, and prints the owner-login URL, the ChatGPT MCP
URL, and the exact `ownmesh setup` command for the next step.
Details: [`docs/deploy-cloudflare.md`](./docs/deploy-cloudflare.md),
[`docs/chatgpt-connection.md`](./docs/chatgpt-connection.md).

### 3. Connect a machine

One command runs the preflight and sandbox probe, writes the configuration,
and enrolls this device against your control plane:

```bash
ownmesh up --domain your-worker.example
```

Add `--non-interactive` for scripted installs (it fails closed instead of
prompting). On a desktop you can instead launch the TUI and choose
**Finish setup**.

```bash
ownmesh
```

SSH or headless servers print a URL and short code that you approve on
another device:

```bash
ownmesh setup --control-plane-url https://your-worker.example --quickstart --device-login --non-interactive --force
```

### 4. Verify

Read-only; changes nothing. Add `--check-network` to also probe the control
plane's `/health`:

```bash
ownmesh doctor --json
```

### Corporate networks (proxy and private CA)

The device agent's control-plane connection honors an outbound HTTP proxy and
extra enterprise root CAs. Configure them in `config.toml`, or leave them unset
and use the environment (`HTTPS_PROXY` / `ALL_PROXY` with `NO_PROXY`, and
`OWNMESH_CA_BUNDLE` / `SSL_CERT_FILE`):

```toml
[network]
proxy_url = "http://proxy.corp.example:3128"
ca_bundle_path = "/etc/ssl/certs/corp-root.pem"
```

Extra CAs are added to the platform roots, never substituted for them. Put
proxy credentials in `HTTPS_PROXY` for the service, not in `config.toml`; a
proxy that answers `407` is reported as `OWNMESH_E_PROXY_AUTH`. The agent also
measures control-plane time, so a host clock that is minutes off does not
break request expiry checks.

## Generic external CLI sessions

OwnMesh intentionally has no first-class coding-agent profiles or
vendor-specific adapters. Launch any external CLI through the generic session
surface by supplying its exact executable and argument vector:

```bash
ownmesh session open dev_example --idempotency-key session-001 -- my-tool --mode batch
```

The MCP equivalent is `ownmesh_session_open` with `program: "my-tool"` and
`args: ["--mode", "batch"]`. OwnMesh authorizes and audits launching and
controlling that process/session; it does not interpret or authorize tools that
the external CLI invokes internally. `workspace_id` and `cwd` select path
resolution context but are not an operating-system sandbox. Use OS isolation
when the child process itself must be confined.

## Security model

- You own the control plane. There is no mandatory central service.
- Telemetry, cloud file relay, and automatic update checks are off by
  default. Files, command output, and logs stay local unless an operation
  explicitly moves them.
- Credentials live in the OS credential store, not in `config.toml`.
- Admin actions are typed operations, never generic method/parameter
  passthrough. A same-user local socket does not count as human presence.
- `ownmeshd` always runs as your user. The optional privileged broker has no
  network access and is installed separately:

```bash
sudo ownmesh privileged install && ownmesh service install
```

(On Windows, run the first command in an Administrator PowerShell, then the
second as the normal user.)

- Full Access has no hidden hard deny. Whichever policy you choose still
  applies its documented allow/ask/deny behavior.

## Release assurance, and what is still open

Releases ship as portable archives for Windows x64, macOS arm64/x64, and
Linux musl arm64/x64, each with SHA-256 checksums, a mandatory minisign
signature, CycloneDX SBOMs, and GitHub build provenance.

Things we have verified vs. things still pending:

- The networkless privileged-broker lifecycle is implemented on all three
  operating systems. Linux has a native root receipt; macOS/Windows native
  receipts and the full MCP → agent → broker receipt are still open evidence,
  and we do not claim them as proven.
- ChatGPT dynamic registration, OAuth, passkey return, refresh, and MCP
  linking are implemented and covered by local reproducible suites. No live
  ChatGPT receipt is recorded in the repository yet, so ChatGPT stays
  `unverified` in [`docs/client-compatibility.md`](./docs/client-compatibility.md)
  until one is; automated external verification is also pending.
- Authenticode, Apple notarization, MSI/NSIS, and native macOS packages are
  not part of this release train.

## Development

Rust `1.92`, Node `>= 22.6`, and `pnpm 9.15.0` are pinned by the repository.
The quality gates:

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

CI runs the same gates through `python3 scripts/ci/run.py <suite>` (for example
`rust-linux` and `rust-linux-stateful`); the suite commands live in
[`scripts/ci/suites.toml`](./scripts/ci/suites.toml). See
[`CONTRIBUTING.md`](./CONTRIBUTING.md) for setup and PR expectations.

## Documentation

- [Japanese README](./README.ja.md)
- [Architecture](./ARCHITECTURE.md)
- [Changelog](./CHANGELOG.md)
- [Supported surface manifest](./release/SUPPORTED_SURFACES.json)
- [Onboarding and service setup](./docs/onboarding.md)
- [Cloudflare deployment](./docs/deploy-cloudflare.md)
- [ChatGPT connection](./docs/chatgpt-connection.md)
- [Threat model](./docs/THREAT_MODEL.md)
- [Security policy](./SECURITY.md)
- [Roadmap](./docs/ROADMAP.md) — what is planned next, and what is not
- [Support](./SUPPORT.md), [Governance](./GOVERNANCE.md), and [Maintainers](./MAINTAINERS.md)

## License

Apache License 2.0 — see [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
