# OwnMesh Definition of Done — release-quality audit

**Release train:** v2.0.0 (status headers and caveats updated for v2.0.0; the
per-item evidence notes were last audited against v1.2.33 and keep their
historical version references)

**Audit date:** 2026-09-05 (v1.2.33 baseline); status refreshed for v2.0.0

**Authority:** `OWNMESH_SPECIFICATION.ja.md` §33 and the shipped-surface registry

**Shipped-surface authority:**
[`release/SUPPORTED_SURFACES.json`](../release/SUPPORTED_SURFACES.json)

## Conclusion

OwnMesh v2.0.0 is a stable release for the product surface admitted by the
machine-checked registry. The Rust unsupported registries and the manifest both
contain zero intentionally unimplemented CLI surfaces. Parser acceptance alone
does not count: the admitted commands have fail-closed handlers and the relevant
local or authenticated control-plane route. Registry `completeness_claim` is
**true** because there are no admitted-but-unimplemented surfaces or
surface-specific evidence waivers. The separate release-evidence receipt stays
false while external platform, packaging, ChatGPT automation, and independent
review blockers remain.

The stability/MCP hardening shipped in v1.2.25 is tracked in
[`STABILITY_MCP_HARDENING.md`](./STABILITY_MCP_HARDENING.md). Release workflows
generate `ownmesh-release-evidence.json` from exact artifact hashes and gate
results, with completeness false while any `W-*` blocker remains.

This scoped completeness claim is deliberately narrower than §33 of the full
target specification. Native code signing/notarization, some cross-platform
privileged-route receipts, a fully automated external ChatGPT receipt, and an
independent security review remain separate evidence or packaging work. Those
items do not make implemented commands “beta”, but they also must not be
reported as completed proof.

Legend: **done** = shipped behavior and repository evidence cover the item ·
**partial** = useful shipped behavior exists, but the broader specification or
external evidence is incomplete · **out of scope** = explicitly not part of the
v2.0.0 stable product surface.

## §33 DoD (18 items)

| # | DoD item | Honest status | Evidence / remaining gap |
|---|---|---|---|
| 1 | Signed release Win/macOS/Linux | **partial** | Five portable archives (Windows x64, macOS arm64/x64, Linux musl arm64/x64) are gated with LICENSE/NOTICE/README/notes, non-empty CycloneDX SBOMs, SHA-256 checksums, mandatory minisign signature, and GitHub provenance. Authenticode, Apple notarization, universal/native installers remain out of scope. |
| 2 | Deploy to own Cloudflare | **done** | Guided deployment creates/reuses account resources, applies D1 migrations, deploys the Worker, provisions required secrets, and reports connection URLs. |
| 3 | D1/DO/Worker auto provision | **done** | Wrangler configuration, migrations, Durable Object binding, and guided resource provisioning are shipped; the user still supplies and owns the Cloudflare account. v1.2.33 adds the tenant OperationRoom binding, the v3 SQLite migration, the retention cron trigger, and migration 0022 (bootstrap seed, five redundant hot-index drops, quota-probe and cutover tables). |
| 4 | OAuth ChatGPT Personal Plugin | **partial** | DCR, bounded CIMD validation, authorization-code/PKCE, RFC 9207 issuer responses, rotating refresh, encrypted 60-second exact-retry convergence receipts, passkey owner login, and exact callbacks are implemented. Expired, mismatched, and advanced-family refresh reuse remains fail-closed. v1.2.33 adds budget admission with read_only/auth_only degraded modes, quota-aware readiness, and structured 503 + Retry-After semantics so quota exhaustion degrades explicitly instead of killing OAuth. No live ChatGPT receipt is recorded in the repository, so ChatGPT compatibility stays `unverified` in [`client-compatibility.md`](./client-compatibility.md) until one is; manual verification and automated external E10 evidence remain open. |
| 5 | Normal Chat read/write/command/session tools | **done** | Public MCP routing serves legacy `2025-03-26` and stateless modern `2026-07-28` from one authorization core with catalog-v2 compatibility. Catalog v1 is retained only as historical release evidence. Bounded `ownmesh mcp serve --stdio` is implemented with authenticated issuer binding, bounded messages, and no local-routing fallback. |
| 6 | CLI/TUI set Full User / Full Access | **done** | No-argument TUI launch, setup policy selection, typed presets, and structured policy mutation are supported. Sensitive mutation uses fresh passkey approval. |
| 7 | Privileged Broker per OS | **partial** | Networkless native lifecycle is implemented on Linux, macOS, and Windows while `ownmeshd` remains unprivileged. Linux has a native root receipt; macOS/Windows native release receipts and the full public E8 route remain open evidence. |
| 8 | Generic command + arbitrary CLI PTY | **done** | Local exact-argv execution, authenticated remote exec/session creation, PTY lifecycle, bounded replay, process-tree termination, and explicit idempotency are supported. Raw shell is an explicit mode and never silently replaces structured execution. v1.2.16 binds command approval to the exact invocation entry, canonical backing identity, classification, and `argv[0]`; drift returns `OWNMESH_E_EXECUTABLE_IDENTITY_DRIFT`, and generic/review command spawn consumes a prepared executable whose verified image remains under custody through OS spawn (ADR 0013). v1.2.25 extends Linux custody to the shebang script/interpreter compound with sealed snapshots and a bounded Node loader, and moves elevated broker waits outside the runtime mutex while retaining captured request authority and exact finalization. On macOS, ordinary images use private snapshot custody while `SF_RESTRICTED` Apple platform images use a revalidated, root-owned, daemon-non-writable backing path with the approved invocation preserved as `argv[0]`. Completed op-journal receipts have a bounded 30-day terminal lifecycle (ADR 0010), with fail-closed persistence/recovery and schema-stable compact receipts; prior-process in-progress markers become durable orphaned state and are never auto-retried. Default interactive sessions resolve their shell through the same shared resolver as detection/execution, so a bare `cmd.exe` that a workspace/current-directory file could shadow is rewritten to the absolute system path. Windows batch shims (`.cmd`/`.bat`) are classified `raw_shell` (their content is shell semantics), so a raw_shell-denying policy cannot authorize them. |
| 9 | External CLI interoperability | **done** | External CLIs use the same generic exact-`program`/`args` command, process, PTY, and session model as every executable. OwnMesh ships no coding-agent Profile registry, vendor adapter, authentication probe, normalized vendor event model, or native vendor-session resume claim. ADR 0018 defines the process authorization boundary. |
| 10 | Session observer/controller handoff | **done** | Session list/show/attach/claim/release/give/close/terminate, observer ACLs, expiring controller leases, durable handoff, and bounded replay are shipped and regression-tested. Journal-health surfacing (system.diagnose + doctor) covers transition and op-journal state, and controller-mutating, terminal, and sidecar-input operations are fenced while a session transition is unresolved. |
| 11 | TUI en/ja/zh-Hans/ru | **done** | The Ratatui UI and no-argument CLI handoff ship with en-US, ja-JP, zh-Hans, and ru-RU resources plus locale/snapshot coverage. |
| 12 | R2/TURN relay default disabled | **done** | Relay is absent/disabled by default and the fail-closed invariant is tested. LAN/P2P discovery depth is not required for the v1.2.16 transfer route. |
| 13 | Central telemetry default disabled | **done** | Setup defaults telemetry off; doctor and update keep network access off unless configured or explicitly requested. |
| 14 | Local file/log not cloud-persisted by default | **done** | Local-first defaults are regression-tested. Transfer persists only explicitly requested bounded artifact pages and excludes credentials/private key material. |
| 15 | Policy allow/ask/deny + temporary grant | **done** | Typed policy show/validate/explain/preset/rule mutation, exact approval decisions, bounded temporary grants, and distinct bounded tool grants (`grant_type: "bounded_tool"`, ADR 0012) are shipped. Temporary grants still refuse `command.*`. Bounded grants lift **Ask** only (Deny wins, including recommended/workspace_only `command.run`) with an explicit tool allowlist, TTL ≤ 4h, and optional max-use. Batch `/approve` binds a server-side payload-hash commitment; deny-all needs no passkey. |
| 16 | Device revoke, lockdown, token revoke | **done** | Device lifecycle, lockdown/unlock, and typed token revoke are implemented. Security-sensitive recovery/mutation requires fresh operation-bound passkey approval. |
| 17 | Security tests, fuzz, audit, SBOM, signed update | **partial** | Blocking CI/security gates, fuzz targets, strict SBOM generation, signed update, and fail-closed release dependencies ship. Independent external review and native platform signing remain open. |
| 18 | Apache-2.0, SECURITY, CONTRIBUTING, threat model | **done** | Repository policy and security documentation exist and distinguish stable product scope from aspirational specification scope. v1.2.16 documents prepared executable custody and exact invocation binding (ADR 0013), scoped systemd --user reconciliation (ADR 0011), and bounded op-journal retention (ADR 0010). |

## Release-quality gates

- Rust 1.92.0, Node >= 22.6, and pnpm 9.15.0 are pinned.
- CI requires Rust format, strict Clippy, build, and tests with lockfile
  enforcement, plus frozen TypeScript install/test/typecheck/lint and Wrangler
  dry-run.
- Release publication does not re-run CI or Security. It proves that the
  exact tag SHA already passed `CI / required` and `CI / security-required`
  (release eligibility); a failed prerequisite prevents build and publish.
- Publication also depends on a downloaded, checksum-verified Linux x64
  release archive passing the deterministic workerd device, filesystem,
  command, generic session, restart/recovery, and two-Agent transfer suites.
- Every platform archive must contain the current LICENSE, NOTICE, README, and
  tag-selected release notes. Empty SBOM fallback is forbidden.
- Formal publication requires the enrolled minisign key; unsigned degraded
  release is forbidden. Provenance is attested by GitHub.
- `scripts/check_release_quality.py` checks the publish graph, fail-closed
  workflow patterns, exact-artifact E2E dependency, toolchain/version alignment,
  release-note selection, and the registry-backed surface manifest. For
  v2.0.0 the unsupported CLI count and surface-specific evidence waiver count
  are both zero.
- Release tags are annotated. Per
  [ADR 0001](./adr/0001-release-signing-sbom-provenance.md) they are also
  **signed** (GPG or SSH) when the release operator has signing configured:

  ```bash
  git tag -s "v${VERSION}" -m "OwnMesh v${VERSION}"
  git tag -v "v${VERSION}"   # verify before pushing
  ```

  Tag signing attests who cut the release; it complements and never replaces the
  mandatory minisign signature over `SHA256SUMS`, which is what consumers verify.
  Tag signatures are not yet enforced by CI and are therefore not claimed as a
  guarantee — see [`ROADMAP.md`](./ROADMAP.md).

## Explicit caveats and non-goals

| ID | Scope | What it means |
|---|---|---|
| W-SIGN | Authenticode / Apple signing and notarization | Portable minisign is enrolled and mandatory; native platform signing is not claimed. |
| W-E8-RECEIPTS | macOS/Windows native broker receipt and full public privileged route | Implementation and unit/loopback evidence do not substitute for the missing opt-in native/public receipts. |
| W-E10-AUTO | Live and automated external ChatGPT exercise | Local reproducible suites do not equal a live third-party receipt. No live ChatGPT receipt is recorded yet; ChatGPT stays `unverified` in `client-compatibility.md`. |
| W-EXT-SEC | Independent external security review | Internal tests and review do not constitute an independent audit. |
| W-PACKAGING | MSI/NSIS and native/universal macOS package | Portable signed archives and verified one-line installers are the v2.0.0 distribution contract. |

These caveats disclose evidence and scope. They do not reclassify implemented,
registry-admitted commands as unsupported, and they do not convert a
broader §33 **partial** row into **done**.

## Required regression invariants

- Full Access has no hidden hard denies.
- The privileged broker remains networkless and `ownmeshd` remains user-level.
- Relay, telemetry, and automatic update network access remain off by default.
- A requested remote target never falls back to a local action.
- Security mutations require a typed operation and fresh, operation-bound human
  approval; arbitrary method/parameter passthrough is forbidden.
- Apache-2.0 remains the repository license and secrets/private signing keys are
  never committed.
