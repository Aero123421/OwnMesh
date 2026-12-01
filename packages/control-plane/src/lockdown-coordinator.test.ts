/**
 * #375 global kill-switch: LockdownCoordinatorDO triggered through the Worker
 * with an offline Ed25519 break-glass key while every D1 call throws. Active
 * rooms are closed with 4008, the gate refuses traffic, and replayed, expired,
 * forged, action-swapped, or unconfigured break-glass requests are refused.
 * Lift requires the cutoff revocation to land in D1 first.
 */
import assert from "node:assert/strict";
import test from "node:test";
import worker, { __setTestStore } from "./index.ts";
import { AuditLedgerDO, verifyAuditExport } from "./audit-ledger.ts";
import { DeviceRoom } from "./device-room.ts";
import { breakGlassMessage, LockdownCoordinatorDO, lockdownActive, lockdownCutoffMs, type LockdownRecord } from "./lockdown-coordinator.ts";
import { sqliteStore } from "./__tests__/owner-harness.ts";
import { attachment, installWebSocketGlobals, mockSocket, mockState, ROOM_SECRET } from "./__tests__/room-harness.ts";
import { ed25519Key, kvState, namespaceOf, type Ed25519TestKey } from "./__tests__/sre-harness.ts";
import type { SqlDatabase, SqlStatement } from "./store.ts";

const ISSUER = "https://cp.test";
const ctx = { waitUntil: () => undefined } as unknown as ExecutionContext;
let nonceSeq = 0;

async function proof(key: Ed25519TestKey, action: "lockdown" | "lift", reason: string, opts: { ts?: number; audience?: string; ttl?: number } = {}) {
  const nonce = `nonce_${Date.now()}_${(nonceSeq += 1)}_abcdef`;
  const timestamp_ms = opts.ts ?? Date.now();
  const signature = await key.sign(await breakGlassMessage(action, opts.audience ?? ISSUER, nonce, timestamp_ms, reason, opts.ttl));
  return { nonce, timestamp_ms, signature };
}

async function fixture(pubkey?: string) {
  installWebSocketGlobals();
  const { store, db } = sqliteStore();
  const real = (store as unknown as { db: SqlDatabase }).db;
  await store.ensureBootstrap();
  const preLockdown = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read ownmesh.admin");
  let d1Down = true;
  const d1: SqlDatabase = {
    prepare(query: string): SqlStatement {
      if (d1Down) throw new Error("D1_ERROR: database unavailable");
      return real.prepare(query);
    },
    async batch<T>(statements: SqlStatement[]): Promise<T[]> {
      if (d1Down) throw new Error("D1_ERROR: database unavailable");
      return real.batch!(statements) as Promise<T[]>;
    },
  };
  const rooms = new Map<string, DeviceRoom>();
  const sockets = new Map<string, ReturnType<typeof mockSocket>>();
  for (const id of ["dev_room_a", "dev_room_b", "dev_room_c"]) {
    const room = new DeviceRoom(mockState(), { DB: d1 as unknown as D1Database, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ISSUER });
    await room.ready;
    const socket = mockSocket(attachment("agent", id, `ags_${id}`, "f".repeat(64)));
    room.wsSessions.set(socket as unknown as WebSocket, `ags_${id}`);
    room.router.registerSession(socket.attachment!);
    rooms.set(id, room);
    sockets.set(id, socket);
  }
  const deviceRoom = namespaceOf((name) => rooms.get(name)!);
  const ledger = new AuditLedgerDO(kvState(), { SESSION_SECRET: ROOM_SECRET });
  const auditNs = namespaceOf(() => ledger);
  const coordinatorEnv = { SESSION_SECRET: ROOM_SECRET, OWNMESH_BREAK_GLASS_PUBKEY: pubkey, DEVICE_ROOM: deviceRoom, AUDIT_LEDGER: auditNs, DB: d1 };
  const coordinator = new LockdownCoordinatorDO(kvState(), coordinatorEnv);
  const env = {
    DB: d1, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ISSUER, OWNER_TOKEN_HASH: "0".repeat(64), OWNMESH_BREAK_GLASS_PUBKEY: pubkey,
    DEVICE_ROOM: deviceRoom, AUDIT_LEDGER: auditNs, LOCKDOWN_COORDINATOR: namespaceOf(() => coordinator),
  };
  // Rooms register at WS accept; the registry lives in DO storage (no D1).
  for (const id of rooms.keys()) {
    await coordinator.fetch(new Request("https://lockdown/register", { method: "POST", body: JSON.stringify({ device_id: id }) }));
  }
  __setTestStore(store);
  return { store, db, env, sockets, ledger, coordinator, preLockdown, setD1Down: (down: boolean) => { d1Down = down; } };
}

function post(env: object, path: string, body: unknown, headers: Record<string, string> = {}): Promise<Response> {
  return worker.fetch(new Request(`${ISSUER}${path}`, {
    method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body),
  }), env as never, ctx);
}

test("break-glass lockdown works with D1 down, closes every room with 4008, and gates traffic", async () => {
  const key = await ed25519Key();
  const f = await fixture(key.publicHex);
  const realNow = Date.now;
  const blocked = { limit: async () => ({ success: false }) };
  try {
    const emergencyEnv = { ...f.env, AUTH_RATE_LIMITER: blocked, EMERGENCY_RATE_LIMITER: blocked };
    const reason = "credential leak suspected";
    const body = { reason, break_glass: await proof(key, "lockdown", reason) };
    const res = await post(emergencyEnv, "/v2/admin/lockdown", body);
    assert.equal(res.status, 200);
    const out = (await res.json()) as { lockdown: LockdownRecord; fanout: { notified: number; failed: number; sockets_closed: number }; d1_revoked: boolean };
    assert.equal(out.lockdown.epoch, 1);
    assert.equal(out.lockdown.active, true);
    assert.equal(out.lockdown.triggered_by, "break_glass");
    assert.match(out.lockdown.seal ?? "", /^[0-9a-f]{64}$/);
    assert.deepEqual(out.fanout, { notified: 3, failed: 0, sockets_closed: 3 });
    assert.equal(out.d1_revoked, false);
    assert.equal(out.lockdown.revocation_pending, true);
    for (const socket of f.sockets.values()) {
      assert.deepEqual(socket.closed, { code: 4008, reason: "lockdown" });
      assert.equal(JSON.parse(socket.sent.at(-1)!).type, "control.lockdown");
    }

    // The gate refuses traffic (no D1 needed); liveness and owner sign-in stay reachable.
    const mcp = await worker.fetch(new Request(`${ISSUER}/mcp`, { method: "POST", body: "{}" }), f.env as never, ctx);
    assert.equal(mcp.status, 503);
    assert.equal(((await mcp.json()) as { error: string }).error, "lockdown_active");
    assert.equal((await worker.fetch(new Request(`${ISSUER}/health`), f.env as never, ctx)).status, 200);
    const login = await worker.fetch(new Request(`${ISSUER}/login`), f.env as never, ctx);
    assert.notEqual(((await login.text()).includes("lockdown_active")), true);

    // Replay of the exact signed request is refused.
    assert.equal((await post(f.env, "/v2/admin/lockdown", body)).status, 409);

    // Lift while D1 is down: refused until the cutoff revocation lands.
    assert.ok(out.lockdown.triggered_at_ms);
    const cutoff = lockdownCutoffMs(out.lockdown.triggered_at_ms);
    Date.now = () => cutoff - 1;
    const windowToken = await f.store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
    Date.now = () => cutoff + 1;
    const laterToken = await f.store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
    const liftDown = await post(f.env, "/v2/admin/lockdown/lift", { break_glass: await proof(key, "lift", "") });
    assert.equal(liftDown.status, 409);
    assert.equal(((await liftDown.json()) as { error: string }).error, "revocation_pending");

    f.setD1Down(false);
    const lifted = await post(f.env, "/v2/admin/lockdown/lift", { break_glass: await proof(key, "lift", "") });
    assert.equal(lifted.status, 200);
    const liftedBody = (await lifted.json()) as { lockdown: LockdownRecord };
    assert.deepEqual([liftedBody.lockdown.active, liftedBody.lockdown.epoch, liftedBody.lockdown.revocation_pending], [false, 1, false]);
    // Every token issued before the trigger is revoked; the D1 mirror is updated.
    assert.equal(await f.store.getAccess(f.preLockdown.access_token), null);
    assert.equal(await f.store.getAccess(windowToken.access_token), null);
    assert.ok(await f.store.getAccess(laterToken.access_token));
    assert.equal((await f.store.getPrincipal("prin_dev"))?.revocation_epoch, 2);
    const mirror = f.db.prepare(`SELECT epoch, active FROM lockdown_state WHERE id = 1`).get() as { epoch: number; active: number };
    assert.deepEqual([mirror.epoch, mirror.active], [1, 0]);
    // Traffic flows again.
    const after = await worker.fetch(new Request(`${ISSUER}/mcp`, { method: "POST", body: "{}" }), f.env as never, ctx);
    assert.notEqual(after.status, 503);

    // The ledger holds a verifiable trigger + lift.
    const exported = await f.ledger.fetch(new Request("https://audit-ledger/export"));
    const verdict = await verifyAuditExport(ROOM_SECRET, await exported.text());
    assert.deepEqual(verdict.ok && verdict.entries.map((e) => e.kind), ["lockdown.triggered", "lockdown.lifted"]);
  } finally {
    Date.now = realNow;
    __setTestStore(null);
  }
});

test("break-glass rejects expired, forged, action-swapped, cross-audience, and unconfigured requests", async () => {
  const key = await ed25519Key();
  const f = await fixture(key.publicHex);
  try {
    const expect = async (body: unknown, status: number, error: string) => {
      const res = await post(f.env, "/v2/admin/lockdown", body);
      assert.equal(res.status, status, error);
      assert.equal(((await res.json()) as { error: string }).error, error);
    };
    await expect({ break_glass: await proof(key, "lockdown", "", { ts: Date.now() - 6 * 60_000 }) }, 401, "break_glass_expired");
    await expect({ break_glass: await proof(await ed25519Key(), "lockdown", "") }, 401, "break_glass_signature");
    await expect({ break_glass: await proof(key, "lift", "") }, 401, "break_glass_signature");
    await expect({ break_glass: await proof(key, "lockdown", "", { audience: "https://other.example" }) }, 401, "break_glass_signature");
    await expect({ reason: "changed", break_glass: await proof(key, "lockdown", "original") }, 401, "break_glass_signature");
    await expect({ break_glass: { nonce: "x", timestamp_ms: Date.now(), signature: "00" } }, 400, "invalid_break_glass");
    // A bearer token — even ownmesh.admin — cannot trigger a lockdown (fresh passkey or break-glass only).
    const bearer = await post(f.env, "/v2/admin/lockdown", {}, { authorization: `Bearer ${f.preLockdown.access_token}` });
    assert.equal(bearer.status, 403);
    // Nothing above changed the lockdown state.
    const mcp = await worker.fetch(new Request(`${ISSUER}/health/ready`), f.env as never, ctx);
    assert.equal((await mcp.json() as { lockdown_active: boolean }).lockdown_active, false);
  } finally {
    __setTestStore(null);
  }
  const unconfigured = await fixture(undefined);
  try {
    const res = await post(unconfigured.env, "/v2/admin/lockdown", { break_glass: await proof(key, "lockdown", "") });
    assert.equal(res.status, 403);
    assert.equal(((await res.json()) as { error: string }).error, "break_glass_not_configured");
  } finally {
    __setTestStore(null);
  }
});

test("a lockdown TTL never reopens traffic while pre-trigger revocation is pending", () => {
  const base: LockdownRecord = {
    epoch: 2, active: true, reason: null, triggered_by: "owner", triggered_at_ms: 1_000,
    expires_at_ms: 61_000, lifted_at_ms: null, revocation_pending: false, seal: null,
  };
  assert.equal(lockdownActive(base, 60_999), true);
  assert.equal(lockdownActive(base, 61_000), false, "TTL ends a lockdown whose revocation landed");
  assert.equal(lockdownActive({ ...base, revocation_pending: true }, 999_999), true, "pending revocation holds it closed");
  assert.equal(lockdownActive({ ...base, expires_at_ms: null }, Number.MAX_SAFE_INTEGER), true);
  assert.equal(lockdownActive({ ...base, active: false }, 0), false);
});

test("break-glass binds ttl_ms: injected, changed, or dropped TTLs are refused by the Worker and the DO", async () => {
  const key = await ed25519Key();
  const f = await fixture(key.publicHex);
  try {
    const expect = async (body: unknown, status: number, error: string) => {
      const res = await post(f.env, "/v2/admin/lockdown", body);
      assert.equal(res.status, status, error);
      assert.equal(((await res.json()) as { error: string }).error, error);
    };
    // An indefinite signed lockdown cannot be turned into a self-expiring one, and vice versa.
    await expect({ ttl_ms: 60_000, break_glass: await proof(key, "lockdown", "") }, 401, "break_glass_signature");
    await expect({ ttl_ms: 3_600_000, break_glass: await proof(key, "lockdown", "", { ttl: 60_000 }) }, 401, "break_glass_signature");
    await expect({ break_glass: await proof(key, "lockdown", "", { ttl: 60_000 }) }, 401, "break_glass_signature");
    // Malformed TTLs are refused before any signature work.
    for (const ttl of [59_999, 60_000.5, "60000", 31 * 86_400_000]) {
      await expect({ ttl_ms: ttl, break_glass: await proof(key, "lockdown", "") }, 400, "invalid_ttl");
    }

    // The DO re-verifies on its own: a tampered TTL that bypasses the Worker pre-check is still refused,
    // and an invalid TTL never burns the nonce.
    const direct = (body: Record<string, unknown>) => f.coordinator.fetch(new Request("https://lockdown/trigger", {
      method: "POST", body: JSON.stringify({ actor: "break_glass", audience: ISSUER, ...body }),
    }));
    const indefinite = await proof(key, "lockdown", "");
    assert.equal((await direct({ ttl_ms: 60_000, break_glass: indefinite })).status, 401);
    const unburned = await proof(key, "lockdown", "");
    assert.equal((await direct({ ttl_ms: 1, break_glass: unburned })).status, 400);
    assert.equal(((await (await post(f.env, "/v2/admin/lockdown", { break_glass: unburned })).json()) as { lockdown: LockdownRecord }).lockdown.expires_at_ms, null);

    // The exact signed TTL is honoured.
    const res = await post(f.env, "/v2/admin/lockdown", { ttl_ms: 120_000, break_glass: await proof(key, "lockdown", "", { ttl: 120_000 }) });
    assert.equal(res.status, 200);
    const { lockdown } = (await res.json()) as { lockdown: LockdownRecord };
    assert.equal(lockdown.expires_at_ms! - lockdown.triggered_at_ms!, 120_000);
  } finally {
    __setTestStore(null);
  }
});

test("a warm isolate never serves a stale inactive lockdown after the coordinator fails", async () => {
  const f = await fixture(undefined);
  const realNow = Date.now;
  try {
    let mode: "up" | "throw" | "500" = "up";
    const env = {
      ...f.env,
      LOCKDOWN_COORDINATOR: namespaceOf(() => (mode === "up" ? f.coordinator : {
        fetch: async () => {
          if (mode === "throw") throw new Error("coordinator unreachable");
          return new Response("{}", { status: 500 });
        },
      })),
    };
    const mcp = async () => worker.fetch(new Request(`${ISSUER}/mcp`, { method: "POST", body: "{}" }), env as never, ctx);
    const warm = await mcp();
    assert.notEqual(warm.status, 503, "the isolate caches active: false");
    let skew = 0;
    Date.now = () => realNow() + skew;
    for (const failure of ["throw", "500"] as const) {
      mode = failure;
      skew += 2_000; // past the 1 s gate cache
      for (let i = 0; i < 2; i += 1) {
        const res = await mcp();
        assert.equal(res.status, 503, failure);
        assert.equal(((await res.json()) as { error: string }).error, "lockdown_state_unavailable", failure);
      }
    }
    mode = "up";
    assert.notEqual((await mcp()).status, 503, "traffic resumes once the coordinator answers");
  } finally {
    Date.now = realNow;
    __setTestStore(null);
  }
});


test("lockdown serializes lift behind trigger fan-out and cleans storage in bounded deletes", async () => {
  const { store } = sqliteStore();
  await store.ensureBootstrap();
  const db = (store as unknown as { db: SqlDatabase }).db;
  const key = await ed25519Key();
  const state = kvState();
  const now = Date.now();
  for (let i = 0; i < 260; i++) {
    state.data.set(`bg:expired_${i}`, now - 1);
    state.data.set(`room:stale_${i}`, 0);
  }
  const sizes: number[] = [];
  const remove = state.storage.delete.bind(state.storage);
  function checkedDelete(key: string): Promise<boolean>;
  function checkedDelete(keys: string[]): Promise<number>;
  function checkedDelete(keys: string | string[]): Promise<boolean | number> {
    if (typeof keys === "string") return remove(keys);
    sizes.push(keys.length);
    assert.ok(keys.length <= 128);
    return remove(keys);
  }
  state.storage.delete = checkedDelete;
  state.data.set("room:live", now);
  let releaseFanout!: () => void;
  let enteredFanout!: () => void;
  const fanout = new Promise<void>((resolve) => { releaseFanout = resolve; });
  const entered = new Promise<void>((resolve) => { enteredFanout = resolve; });
  const coordinator = new LockdownCoordinatorDO(state, {
    DB: db, SESSION_SECRET: ROOM_SECRET, OWNMESH_BREAK_GLASS_PUBKEY: key.publicHex,
    DEVICE_ROOM: namespaceOf(() => ({
      async fetch() {
        enteredFanout();
        await fanout;
        return Response.json({ sockets_closed: 0 });
      },
    })),
  });
  const control = (path: string, body: Record<string, unknown>) => coordinator.fetch(new Request(`https://lockdown/${path}`, {
    method: "POST", body: JSON.stringify(body),
  }));
  const trigger = control("trigger", { actor: "break_glass", audience: ISSUER, break_glass: await proof(key, "lockdown", "") });
  const realNow = Date.now;
  try {
    await entered;
    const active = await state.storage.get<LockdownRecord>("lockdown");
    assert.ok(active?.triggered_at_ms);
    Date.now = () => lockdownCutoffMs(active.triggered_at_ms!) + 1;
    const lift = control("lift", { actor: "owner" });
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal((await state.storage.get<LockdownRecord>("lockdown"))?.active, true);
    releaseFanout();
    assert.equal((await trigger).status, 200);
    assert.equal((await lift).status, 200);
    const final = await state.storage.get<LockdownRecord>("lockdown");
    assert.deepEqual([final?.active, final?.epoch], [false, 1]);
    assert.equal((await store.getPrincipal("prin_dev"))?.revocation_epoch, 2, "lift does not advance the epoch twice");
    assert.deepEqual(sizes, [128, 128, 4, 128, 128, 4]);
  } finally {
    releaseFanout();
    Date.now = realNow;
  }
});

test("known routes coalesce lockdown state reads while unknown routes skip the coordinator", async () => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  const ns = namespaceOf(() => ({
    async fetch() {
      await pending;
      return new Response("{}", { status: 503 });
    },
  }));
  const env = { LOCKDOWN_COORDINATOR: ns };
  const fetch = (path: string) => worker.fetch(new Request(`${ISSUER}${path}`), env, ctx);
  try {
    for (const path of ["/unknown", "/auth/nonexistent", "/settings/webhooks/unknown", "/v2/admin/unknown"]) {
      assert.equal((await fetch(path)).status, 404);
    }
    assert.deepEqual(ns.calls, []);
    const responses = Promise.all(Array.from({ length: 8 }, () => fetch("/mcp")));
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.deepEqual(ns.calls, ["global /state"]);
    release();
    assert.ok((await responses).every((response) => response.status === 503));
  } finally {
    release();
  }
});
