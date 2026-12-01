# OwnMesh v2.0.3

OwnMesh v2.0.3 introduces a complete OpenCode-inspired modern minimal redesign
of `ownmesh-tui` along with fail-closed TUI truthfulness and defensive rendering
hardening on the v2.0 line.

The machine-checked shipped contract is
[`release/SUPPORTED_SURFACES.json`](../release/SUPPORTED_SURFACES.json). Both
the manifest and `ownmesh-release-evidence.json` record
`completeness_claim: false` while external release waivers (Authenticode, Apple
notarization, native packages, macOS/Windows native broker receipts, automated
external ChatGPT canaries, and an independent security review) remain open.

## OpenCode-Inspired Modern Minimal TUI (#434, #435)

- **Warm Carbon Surface Hierarchy & Typography**: Replaced heavy box-drawing
  panels with layered dark carbon surfaces (`#0B0C0F` canvas, `#121318` panel,
  `#1A1C23` elevated card), peach accent (`#FAB283`), semantic tinted status
  chips, aligned left accent bars (`▎`), hairline dividers (`─`), and a
  centered 144-column max-width layout on wide terminals.
- **High-Signal Overview**:
  - Added a status hero with check-count subtitle, clean checkmark readiness
    rows (`✓` / `!` / `✗`), and deduplicated quick actions (removing redundant
    tab duplicates and highlighting the primary next step).
  - Added three 3-row KPI metric cards (`Pending approvals`, `Sessions`,
    `Workspaces`) that always report `unknown` — never `0` — while the Agent is
    unreachable.
  - Added a live pending-approval preview card with direct shortcut cue when
    approvals are waiting, a `DaemonInfo`-only Agent runtime card, and calm
    offline recovery guidance with raw IPC details separated into a muted inset
    block.
- **Compact Dialogs, Command Palette & View Polish**:
  - Sized Setup Wizard, Command Palette, Confirm, Help, Connector, and Custody
    dialogs tightly to their content inside a subtle rounded frame with an
    `esc` title cap, hairline keycap footer, and wide-CJK left-border clearing.
  - Upgraded the Command Palette (`Ctrl+K` / `/`) with a framed search box,
    tail-scrolling input that keeps the cursor visible, placeholder, live match
    counter, and grouped `Navigation` / `Actions` sections.
  - Added a grouped keycap Help table, Wizard step breadcrumb trail and honest
    `Done` close hint, 1-column master-list scrollbar, transfer progress meter,
    secondary tab shortcuts (`8 Diagnostics`, `9 Settings`), active Approvals
    pill badge, and `Tab` footer keycaps.

## Fail-Closed Display Honesty & Accessibility (#434, #435)

- **Saved Policy Truthfulness**: Added `AppState::saved_preset()` so unsaved
  Settings edits never alter the header preset chip or suppress the `Full
  Access` warning indicator.
- **Stale/Offline Decision Guard**: Unified `AppState::can_decide()` across
  approval detail keycaps, footer hints, and `queue_decision()` so stale or
  offline approval snapshots never present or open confirmation dialogs.
- **Full Accessibility & 4-Locale Parity**: Verified zero foreground/background
  colors in `NO_COLOR=1`, zero Unicode symbols in `OWNMESH_ASCII=1`, clean
  backdrop/scrollbar contrast in `HighContrast` and `NoColor`, full `SafeText`
  sanitization, 287 keys × 4 locales (`en-US`, `ja-JP`, `zh-Hans`, `ru-RU`),
  and 171 unit + 4 PTY smoke tests.

## Upgrading

- **Control Plane**: No new D1 migrations since v2.0.1. Redeploy the Worker to
  advertise `SERVICE_VERSION = "2.0.3"` via `pnpm --filter @ownmesh/control-plane exec wrangler deploy`.
- **Devices**: Run `ownmesh update` (or reinstall from the signed release
  archives verified against `SHA256SUMS.minisig` and `docs/release-keys/minisign.pub`).
