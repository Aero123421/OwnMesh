---
paths:
  - "crates/ownmesh-{policy,ipc,identity,broker,protocol}/**"
  - "crates/ownmeshd/**"
---

# Rust Security Boundaries

Changes under these crates cross OwnMesh trust boundaries and trigger `security_boundary=true` in CI (`scripts/ci/plan.py`).

## Mandatory Invariants

- **Fail-closed authorization**: Deny by default on missing/invalid tokens, unknown capabilities, malformed payloads, or stale revocation epochs.
- **Exact action binding & replay protection**: Bind approvals and capability grants to exact normalized arguments/targets; enforce idempotency and single-use/bounded replay windows.
- **Networkless privileged broker**: `ownmesh-broker` must remain strictly networkless with minimal privilege scope; never add outbound network I/O or broaden elevated operations.
- **Local IPC authentication**: `ownmesh-ipc` must verify OS peer identity (UID/SID) and enforce strict message size and framing limits before deserializing.
- **Unsafe FFI discipline**: Workspace forbids `unsafe`; only `ownmesh-broker` and `ownmesh-ipc` (in this set) may use `unsafe` for OS FFI, each block tightly scoped with a `// SAFETY:` comment.
- **Zero secret leakage**: Never log, trace, or serialize bearer tokens, session secrets, or private key material into diagnostics or error strings.
- **Protocol lockstep**: Any change in `crates/ownmesh-protocol` must stay in sync with `spec-bundle/schemas/**` and `packages/ownmesh-schema/**`.

## Verification

- Run `cargo test -p ownmeshd -- --test-threads=1` for daemon tests (serial execution required).
- Run `python3 scripts/ci/run.py security-boundary` and check `docs/SECURITY_REVIEW_CHECKLIST.md`.
