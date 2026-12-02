# OwnMesh roadmap

**Baseline:** v2.0.0 · **Last updated:** 2026-12-01

Specification §31.3 asks for a public roadmap. This is it. It records what the
project intends to do next and, just as importantly, what it has decided not to
do — so a reader can tell a gap from a choice.

Two documents bound this one and win where they disagree:

- [`release/SUPPORTED_SURFACES.json`](../release/SUPPORTED_SURFACES.json) is the
  machine-checked contract for what ships today.
- [`docs/DOD_1.0.md`](./DOD_1.0.md) holds the §33 Definition of Done audit and
  the `W-*` evidence waivers.

Nothing here is a dated commitment. Items are ordered by what would most improve
the product, not by effort. Generic external CLI sessions replace the removed
coding-agent Profile layer in v1.2.26 (ADR 0018). The stability/MCP hardening
shipped in v1.2.25 and its explicit partial boundaries are recorded in
[`STABILITY_MCP_HARDENING.md`](./STABILITY_MCP_HARDENING.md).

Cloudflare request-cost hardening shipped in v1.2.27 (ADR 0019): D1 operation
admission and retention are table-size independent, MCP waits and uncertain
delivery retries are bounded, long-command correlation TTLs align with admitted
timeouts, and Agent reconnect uses jitter.

The v1.2.31 maintenance path lets an authenticated control plane acknowledge
durably committed terminal results so a device can reclaim completed journal
receipts without weakening exact-once state. D1 audit metadata is also bounded
by TTL, per-tenant admission, bounded summaries, and indexed maintenance
batches (ADR 0020).

The v1.2.32 OAuth refresh path records a single encrypted, 60-second rotation
receipt so exact duplicate retries and response-loss retransmissions converge
to the same successor token set. Reuse outside that bounded window, binding
mismatches, and replay after the family advances still revoke the family
fail-closed.

v1.2.33 resolves the D1 write-amplification outage class (Issue #224):
narrow status-transition CAS, seeded bootstrap, single receipt cleanup,
throttled device polls, a scheduled retention sweep, and five redundant hot
indexes dropped with EXPLAIN proof. Opt-in tenant OperationRoom authority
(`OWNMESH_OPERATION_STORE=device_do` plus cutover cursor) moves operation
rows off the shared D1 budget with hybrid D1 fallback, and budget admission
degrades explicitly (read_only/auth_only, quota-aware readiness, structured
503 + Retry-After) instead of killing OAuth while health stays green
(ADR 0021). Capacity figures remain projections until the Gate-1 production
baseline confirms them.

ChatGPT CIMD interoperability was refreshed in v1.2.29: OwnMesh negotiates the
current plural token-auth capability list and continues to select only the
public-client `none` method supported by its PKCE token endpoint.

v2.0.0 is a clean break from v1 (see
[`RELEASE_NOTES_v2.0.0.md`](./RELEASE_NOTES_v2.0.0.md)). It adds host OS
sandboxing and the `developer` preset, multi-passkey owner accounts, device
containment, a Durable Object lockdown kill-switch, a hash-chained audit
ledger, the compact `/mcp/v2` catalog, and Transfer v2 primitives. The
`tuf_chain` and `slot_manager` update primitives ship as library modules but
are not yet wired into `ownmesh update`.

## Now — the gap between what the presets promise and what they do

**Widen the middle access preset.** `workspace_only` and `recommended` still
deny command execution and interactive sessions outright. v2.0.0 adds the
`developer` preset as a first middle rung: it auto-runs only vetted developer
commands inside a host OS sandbox when the host can enforce it, and asks for
every other command. Approved commands outside that list, and every
interactive session or PTY, still run unconfined or require
`full_user_access`.
[ADR 0007](./adr/0007-restricted-presets-deny-command-execution.md) records why
the deny exists; extending confinement beyond the vetted list is the open work.

**OS process confinement.** Binding `cwd` does not confine a spawned process,
and a PTY's stdin is arbitrary execution. v2.0.x enforces live OS sandboxing on
Linux via Landlock + seccomp for the vetted `developer` path, while macOS
(Seatbelt profile generator only; `EnforcementTier::Unavailable`) and Windows
(tier definitions only; `host_active_tier() == None`) currently provide
diagnostic probing without runtime spawn enforcement; `ownmesh sandbox doctor`
reports the live tier and gaps per host.
Applying that confinement to sessions and arbitrary approved commands is
per-platform work, and the weakest platform sets the guarantee.

## Next — evidence, not implementation

These are the `W-*` waivers. The code exists; the receipt does not.

| Item | Waiver | What closing it means |
| --- | --- | --- |
| macOS/Windows native broker receipts | `W-E8-RECEIPTS` | Run the privileged lifecycle on real macOS/Windows hosts and publish the transcript, plus the full public MCP → agent → broker route |
| Live and automated external ChatGPT exercise | `W-E10-AUTO` | Record a live ChatGPT receipt (none is in the repository yet, so ChatGPT is `unverified` in [`client-compatibility.md`](./client-compatibility.md)), then a reproducible harness against a live ChatGPT connector |
| Independent security review | `W-EXT-SEC` | An external firm, not the internal checklist |
| Native signing and packaging | `W-SIGN`, `W-PACKAGING` | Authenticode, Apple notarization, MSI/NSIS, native macOS packages. Portable minisign archives stay the contract until then |
| Release tag signing | ADR 0001 follow-up | Annotated tags are already required; GPG/SSH tag signing is configured but not yet claimed as enforced |

## Then — depth the specification asks for and the product does not yet have

- **Finish per-session runtime lock decomposition.** Non-elevated command waits
  are already split, and v1.2.25 applies the same model to
  elevated broker waits. Session supervisor RPCs are bounded but still run
  through the runtime mutex; move transition ownership to session-scoped state
  without weakening controller-epoch fencing or crash recovery.
- **Bounded module decomposition.** The control-plane store/router and daemon
  runtime have grown into large authority-bearing modules. Refactor them only
  as behavior-preserving slices (OAuth/device state, MCP routing, transfer,
  broker) with the existing contract tests kept green after each slice; do not
  combine that structural work with a security or release patch.
- **Localized CLI.** [ADR 0005](./adr/0005-i18n-compile-time-catalog.md) scopes
  localization to the TUI. Extending it means one mechanism shared by CLI and
  TUI plus placeholder validation, and a partial CLI translation is worse than
  none.
- **`ownmesh_search_files`, process tools, and remote log reads over MCP.**
  Tracked in §14.3's implementation-status note. Log bodies deliberately have no
  remote tool; changing that requires deciding where log content may be
  persisted.
- **Cloud-side policy documents.** [ADR 0008](./adr/0008-control-plane-authorization-scopes-and-binding.md)
  explains why the device is the only policy engine today. A multi-admin tenant
  that needs server-side restriction is the use case that would justify one.
- ~~Agent-initiated workspace registry refresh.~~ **Done (v1.2.21):**
  [ADR 0014](./adr/0014-agent-initiated-workspace-registry-refresh.md) added the
  incremental `workspace.registry` message, closing the
  `workspace_not_available` window for brand-new device-local workspaces.
- **LAN discovery and direct P2P transfer depth** (`W-§12`). Relay stays off by
  default regardless.

## Explicitly not planned

- A vendor-hosted OwnMesh SaaS, or any mandatory central service.
- Telemetry, crash upload, or usage analytics enabled by default.
- Cloud file relay as an automatic fallback when direct transfer fails.
- Treating model judgment, tool argument text, or repository content as an
  authorization input.
- First-class coding-agent profiles, vendor-specific protocol adapters,
  authentication detection, normalized vendor events, or native vendor-session
  resume. External CLIs use exact `program`/`args` generic sessions.
- Hidden hard denies under Full Access.

## Working on one of these

Read [`CONTRIBUTING.md`](../CONTRIBUTING.md) first. Anything touching auth,
policy, privilege, or protocol boundaries needs an ADR under
[`docs/adr/`](./adr/) before the implementation, and the roadmap items above are
all in that category.
