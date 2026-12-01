# AGENTS.md

Single source of truth for AI agents and contributors working in OwnMesh.

## Identity & Architecture (OwnMesh v2)

OwnMesh is an Apache-2.0, self-hosted capability runtime that lets AI clients (MCP), humans, and automation operate user-owned Windows, macOS, and Linux devices through a **Cloudflare-only Control Plane** (Workers + D1 + Durable Objects + optional operator-bound R2).

- **Clean-Break v2**: No legacy v1 compatibility shims, no mandatory central SaaS, and no default telemetry or cloud file relay.
- **Fail-Closed Defaults**: Preserve fail-closed authorization, exact action binding, idempotency, replay protection, and revocation epochs. Never weaken a security boundary for convenience.
- **Displayed State Is a Contract**: Never claim support, readiness, or success unless the authoritative implementation and regression tests exist.

## Repository Map

- `crates/` — Rust workspace (CLI `ownmesh`, TUI `ownmesh-tui`, daemon `ownmeshd`, session host, protocol, policy, IPC, identity, FS, exec, transfer, persist, updater, networkless privileged `ownmesh-broker`).
- `packages/control-plane/` — TypeScript Cloudflare Workers control plane, Durable Objects (`DEVICE_ROOM`), and append-only D1 SQL migrations (`migrations/`).
- `packages/ownmesh-schema/` — TypeScript domain types, protocol envelope helpers, and fixture roundtrip tests.
- `spec-bundle/schemas/` — Canonical JSON schemas shared across Rust and TypeScript.
- `scripts/ci/` — Fail-closed change planner (`plan.py`) and canonical suite runner (`run.py`, `suites.toml`).

## Pinned Toolchains

- **Rust**: `1.92.0` (`rust-toolchain.toml`, components: `rustfmt`, `clippy`)
- **Node.js**: `>=22.6` (`package.json`)
- **Package manager**: `pnpm@9.15.0` (`package.json`)

## Build, Test & Lint Commands

```bash
# Unified local gate (when just is installed)
just check

# Canonical CI suites (single source of truth: scripts/ci/suites.toml)
python3 scripts/ci/run.py --list
python3 scripts/ci/run.py rust-linux
python3 scripts/ci/run.py rust-linux-stateful
python3 scripts/ci/run.py typescript
python3 scripts/ci/run.py security-fast
python3 scripts/ci/run.py security-boundary

# Fast single-crate / single-package loops
cargo test -p <crate>
cargo test -p ownmeshd -- --test-threads=1
cargo test -p ownmesh-session-host -- --test-threads=1
pnpm --filter @ownmesh/control-plane test
pnpm --filter @ownmesh/schema test
pnpm -r typecheck && pnpm -r lint
```

## Non-Obvious Compiler & Runtime Gotchas

1. **TS relative imports MUST use `.ts` extensions**: Tests run directly on `node --experimental-strip-types` with no bundler or transpile step.
2. **No `console.*` in non-test TypeScript**: Enforced by `scripts/lint-ts.mjs` (`pnpm -r lint`).
3. **`unsafe` is forbidden workspace-wide except 4 FFI crates**: Root `Cargo.toml` sets `unsafe_code = "forbid"`; only `ownmesh-broker`, `ownmesh-exec`, `ownmesh-fs`, and `ownmesh-ipc` may opt in for minimal OS FFI with `// SAFETY:` comments.
4. **Stateful Rust crates MUST run serially**: `ownmeshd` and `ownmesh-session-host` share process/OS state and require `--test-threads=1` (matching `rust-linux-stateful`).
5. **`RUSTFLAGS=-D warnings` in CI**: Workspace clippy (`all` + `pedantic`) and rustc warnings fail CI; resolve all warnings before committing.

## Anti-Slop & PR Workflow

- **Small, focused diffs**: Change only what the task requires; avoid speculative abstractions, unrequested refactors, or dead code.
- **Keep layers in sync**: Update Rust, TypeScript, `spec-bundle/schemas/`, fixtures, and user-facing docs together when contracts change.
- **Commit authorship**: Include a `Co-Authored-By:` trailer for AI-assisted commits (see `CONTRIBUTING.md`).
- **CodeRabbit**: Do not post duplicate manual `@coderabbitai` triggers; `.coderabbit.yaml` auto-reviews PRs and incremental pushes, and CI enforces a single `coderabbit-gate`.
- **Secrets**: Never read, log, or commit `.dev.vars`, `.env*`, private keys, or credentials.

## Progressive Disclosure (Read Only On Demand)

| When working on... | Read | Notes |
| --- | --- | --- |
| Repo map, local setup, PR policy | `README.md`, `CONTRIBUTING.md` | Authoritative contributor workflow |
| Trust boundaries & security gates | `SECURITY.md`, `docs/THREAT_MODEL.md`, `docs/SECURITY_REVIEW_CHECKLIST.md` | Required before touching security boundaries |
| Architecture & protocol decisions | `docs/adr/` | Read only the relevant ADR(s) |
| CI tiers & path-filtered gates | `docs/ci-test-tiers.md`, `scripts/ci/plan.py` | Fail-closed planner rules |
| Roadmap & release criteria | `docs/ROADMAP.md`, `docs/DOD_1.0.md` | Release scope and completion criteria |
| Cloudflare & MCP operator flows | `docs/deploy-cloudflare.md`, `docs/chatgpt-connection.md` | Deployment and client connection guides |
| Full specification / history | `OWNMESH_SPECIFICATION.ja.md`, `CHANGELOG.md` | **Grep-only on demand — never blind-load** (~75–82 KB each) |
