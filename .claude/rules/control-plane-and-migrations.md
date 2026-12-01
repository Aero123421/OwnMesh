---
paths:
  - "packages/{control-plane,ownmesh-schema}/**"
  - "spec-bundle/schemas/**"
---

# Control Plane, D1 Migrations & Schema Contracts

OwnMesh v2 Control Plane runs exclusively on Cloudflare (Workers + D1 + Durable Objects + optional operator-bound R2).

## Mandatory Invariants

- **TypeScript runtime & lint**: All relative imports MUST use explicit `.ts` extensions (`node --experimental-strip-types`), and `console.*` is forbidden in non-test TypeScript (`scripts/lint-ts.mjs`).
- **Cloudflare Workers compatibility**: Keep Worker code free of Node-only runtime APIs; use D1 for durable state and `DEVICE_ROOM` Durable Objects for hibernatable device WebSockets.
- **Auth & MCP fail-closed rules**: Preserve OAuth 2.1 resource binding, PKCE/one-time auth code redemption, refresh-token rotation receipts, exact action binding, idempotency keys, and principal revocation epochs. `OWNMESH_DEV_AUTH_BYPASS` must remain `false` in production.
- **Append-only D1 migrations**: Add new numbered SQL files under `packages/control-plane/migrations/00NN_*.sql`; never mutate already-applied migrations. Account for D1/SQLite transaction semantics and partial-failure recovery.
- **Cross-language schema lockstep**: Any change in `spec-bundle/schemas/**` or `packages/ownmesh-schema/**` must match Rust `crates/ownmesh-protocol` and pass fixture roundtrip tests.

## Verification

- `pnpm --filter @ownmesh/schema test`
- `pnpm --filter @ownmesh/control-plane test`
- `pnpm -r typecheck && pnpm -r lint` (or `python3 scripts/ci/run.py typescript`)
