# OwnMesh v2.0.2

OwnMesh v2.0.2 is a cross-OS service lifecycle, remote CLI MCP v2 alignment,
daemon atomicity, and 3-OS CI/E2E hardening release on the v2.0 line.

The machine-checked shipped contract is
[`release/SUPPORTED_SURFACES.json`](../release/SUPPORTED_SURFACES.json). Both
the manifest and `ownmesh-release-evidence.json` record
`completeness_claim: false` while external release waivers (Authenticode, Apple
notarization, native packages, macOS/Windows native broker receipts, automated
external ChatGPT canaries, and an independent security review) remain open.

## Cross-OS User-Service Lifecycle & Broker Fixes

- **macOS `LaunchAgent` Lifecycle (#427)**: Fixed `ownmesh service install|start|restart|stop|uninstall`
  on macOS (automatic `gui/<uid>` → `user/<uid>` fallback on headless sessions,
  `launchctl bootstrap` already-loaded recovery, auto-creation of missing
  `config`/`state`/`runtime` directories before canonicalization, and real
  `stderr` error surfacing in TUI setup and `Agentを修復`).
- **Windows Scheduled Task Lifecycle (#429)**:
  - Fixed a real Windows Task Scheduler XML roundtrip bug where `ownmesh service install`
    failed post-install verification: stripped Windows `\\?\` / `\\?\UNC\`
    verbatim canonical prefixes before rendering Task XML and applied Task
    Scheduler 2.0 XSD defaults (such as elided `<RunLevel>LeastPrivilege</RunLevel>`
    and `<Enabled>true</Enabled>`) in `windows_task_identity`, while adding
    field-level drift diagnostics.
  - Hardened `uninstall_windows` to run `schtasks /End` before `/Delete /F` and
    verify IPC is offline before removing `user-service.json`, and made Windows
    `stop()` locale-independent.
- **Linux `systemd --user` & Privileged Broker CLI (#429)**:
  - Kept `probe_linux` honest for disabled units, `deactivating` transitions,
    and unreachable user buses while flagging disabled units as drift in
    `descriptor_state` so reinstall re-enables autostart.
  - Added `--daemon-uid` / `--daemon-gid` (or non-root `SUDO_UID`/`SUDO_GID`)
    forwarding and `--json` structured envelopes to `ownmesh privileged`.
- **Self-Update & Windows IPC (#429)**:
  - Switched Windows live-image parking in `ownmesh-update` to sequence-numbered
    `<name>.old.<pid>.<seq>` with strict numeric suffix cleanup so same-process
    rollback never collides and unrelated `.old.*` files are never deleted.
  - Switched Windows IPC runtime path normalization in `ownmesh-ipc` to Unicode
    case-insensitive `.to_lowercase()`.

## Remote CLI × MCP v2 Alignment, Daemon Atomicity & TUI Resilience

- **Remote CLI Compact MCP v2 Surface (#428)**: Migrated remote CLI commands
  (`exec`, `session`, `transfer`, `cp`, `grants`, `lockdown`, `policy`,
  `approval`) to the compact v2 `/mcp` tools (`ownmesh_exec`,
  `ownmesh_session_control`, `ownmesh_copy`, `ownmesh_artifact`,
  `ownmesh_ops_read`, `ownmesh_admin`) with strict `<untrusted-device-output>`
  unwrapping (`mcp_v2_codec`), `--workspace` / `ws_default` / absolute-`cwd`
  parity, and exact numeric JSON-RPC / v2 error-code fidelity.
- **Daemon Fail-Closed State Safety (#428)**:
  - Rolled back in-memory workspace mutations if `persist_workspaces()` fails.
  - Checked persisted `wiped.flag` (exit `78`) before loading potentially
    corrupted config on startup, and withheld `/wipe-ack` when `wiped.flag`
    cannot be persisted.
- **TUI Service Step Bounds (#428)**: Added a 60-second `SERVICE_STEP_TIMEOUT`
  and concrete stderr summarization for subprocess service repairs in
  `ownmesh-tui`.

## 3-OS Live CI, E2E Containment Coverage & Pipeline Speedups

- **Live Windows & macOS Service CI (#427, #429)**: Added real `LaunchAgent` +
  `ownmeshd` IPC verification on `macos-latest` and real Windows Scheduled Task +
  `ownmeshd.exe` Named Pipe verification on `windows-latest`.
- **PR Fast `workerd-smoke` & Nightly Suites (#431)**:
  - Added `workerd-smoke` on PRs touching daemon/control-plane/remote CLI/schemas
    (real `ownmesh` CLI → OAuth refresh → `/mcp` & `/mcp/v2` → local `workerd` →
    real `ownmeshd`).
  - Added scheduled `nightly-native.yml` for deep Windows/macOS crate suites and
    `test_e2_containment_loopback.py` to nightly/RC E2E (break-glass global
    lockdown 503 + `lockdown.flag` + lift recovery + non-passkey 403 refusal +
    owner-passkey remote wipe signed `/wipe-ack`, `wiped.flag`, exit `78`, and
    relaunch exit `78`).
  - Wired `test_client_compatibility`, `test_integration_bundles`, and
    `test_probe_classification` into `release-policy`, typechecked
    `scripts/tests/fixtures/workerd-core.ts`, and enforced
    `OWNMESH_REQUIRE_LINUX_SANDBOX=1` in Linux CI.
- **CI & Release Speedups (#432)**: Parallelized Linux x64 release builds + RC
  E2E against cross-OS release builds in `release.yml`, adopted pinned
  `cargo-nextest` (with doctest parity), folded `tui-i18n` and deduplicated
  `security-boundary`, enforced suite timeouts in `scripts/ci/run.py`, upgraded
  weekly `security.yml` / `scale.yml`, and refreshed `README.md` / `README.ja.md`
  (#426).

## Upgrading

- **Control Plane**: No new D1 migrations since v2.0.1. Redeploy the Worker to
  advertise `SERVICE_VERSION = "2.0.2"` via `pnpm --filter @ownmesh/control-plane exec wrangler deploy`.
- **Devices**: Run `ownmesh update` (or reinstall from the signed release
  archives verified against `SHA256SUMS.minisig` and `docs/release-keys/minisign.pub`).
