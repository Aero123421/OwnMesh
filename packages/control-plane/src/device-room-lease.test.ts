/**
 * #374 5-minute D1-degraded lease: an authenticated socket rides out a
 * transient D1 outage, unknown errors still fail closed, the lease expires
 * after 300 s of D1 silence, degraded passes flush to audit on recovery, and
 * contain()/lockdown() terminate immediately even while D1 is down.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { DeviceRoom } from "./device-room.ts";
import { DEVICE_AUTH_LEASE_MS, DeviceAuthLease } from "./device-room-lease.ts";
import { signTombstone } from "./tombstone.ts";
import {
  attachment,
  envelope,
  installWebSocketGlobals,
  mockSocket,
  mockState,
  openSqlite,
  ROOM_ISSUER,
  ROOM_SECRET,
  seedDevice,
  DEFAULT_TENANT,
} from "./__tests__/room-harness.ts";
import type { SqlDatabase, SqlStatement } from "./store.ts";
import { internalDoHeaders, sha256Hex } from "./util.ts";

const TRANSIENT = "D1_ERROR: Network connection lost";

function switchable(base: SqlDatabase): { adapter: SqlDatabase; fail(message: string | null): void } {
  let failure: string | null = null;
  return {
    adapter: {
      prepare(query: string): SqlStatement {
        if (failure) throw new Error(failure);
        return base.prepare(query);
      },
      exec: (query: string) => base.exec?.(query),
      async batch<T>(statements: SqlStatement[]): Promise<T[]> {
        if (failure) throw new Error(failure);
        return base.batch!(statements) as Promise<T[]>;
      },
    },
    fail(message) {
      failure = message;
    },
  };
}

async function leasedRoom(deviceId: string) {
  installWebSocketGlobals();
  const { adapter, store } = openSqlite();
  const seeded = await seedDevice(store, deviceId);
  const d1 = switchable(adapter);
  const room = new DeviceRoom(mockState(), { DB: d1.adapter as unknown as D1Database, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ROOM_ISSUER });
  await room.ready;
  room.deviceId = deviceId;
  room.router.deviceId = deviceId;
  const agent = mockSocket(attachment("agent", deviceId, "ags_lease", await sha256Hex(seeded.agentToken)));
  room.wsSessions.set(agent as unknown as WebSocket, "ags_lease");
  room.router.registerSession(agent.attachment!);
  const frame = () => room.webSocketMessage(agent as unknown as WebSocket, JSON.stringify(envelope("ags_lease", "ping", deviceId)));
  return { room, agent, d1, store, frame, seeded };
}

async function rpc(room: DeviceRoom, deviceId: string, op: "contain" | "lockdown", body: unknown): Promise<Response> {
  const text = JSON.stringify(body);
  const headers = await internalDoHeaders(ROOM_SECRET, {
    op, device_id: deviceId, principal_id: "prin_dev", tenant_id: DEFAULT_TENANT, method: "POST", path: `/${op}`, body_sha256: await sha256Hex(text),
  });
  return room.fetch(new Request(`https://device-room/${op}?device_id=${deviceId}`, { method: "POST", headers, body: text }));
}

test("lease keeps an authenticated socket alive through a transient D1 outage, then flushes audit", async () => {
  const { room, agent, d1, store, frame } = await leasedRoom("dev_lease_00001");
  await frame(); // D1 verifies: lease anchored.
  assert.equal(agent.closed, null);
  d1.fail(TRANSIENT);
  await frame();
  await frame();
  assert.equal(agent.closed, null, "socket survives under the lease");
  assert.equal(room.isStorageBroken, false);
  assert.equal(room.authLease.pendingDegraded?.count, 2);
  d1.fail(null);
  await frame();
  assert.equal(room.authLease.pendingDegraded, null, "buffered degraded passes flushed");
  const events = await store.listAudit(DEFAULT_TENANT, 10);
  const flushed = events.find((e) => e.kind === "device.d1_degraded_lease");
  assert.ok(flushed, "one audit event records the degraded window");
});

test("a Worker /operation during a leased outage answers 503 without severing leased sockets", async () => {
  const { room, agent, d1, frame } = await leasedRoom("dev_lease_00006");
  await frame();
  d1.fail(TRANSIENT);
  const body = JSON.stringify({ type: "ownmesh_fs_list", correlation_id: "op_lease_1", payload: { path: "/" } });
  const headers = await internalDoHeaders(ROOM_SECRET, {
    op: "operation", device_id: "dev_lease_00006", principal_id: "prin_dev", tenant_id: DEFAULT_TENANT,
    correlation_id: "op_lease_1", method: "POST", path: "/operation", body_sha256: await sha256Hex(body),
  });
  const res = await room.fetch(new Request("https://device-room/operation?device_id=dev_lease_00006", { method: "POST", headers, body }));
  assert.equal(res.status, 503);
  assert.equal(((await res.json()) as { error: string }).error, "storage_unavailable");
  assert.equal(agent.closed, null, "the leased socket stays up");
  assert.equal(room.isStorageBroken, false);
});

test("without a lease, or for unknown errors, D1 failure still fails closed with 1013", async () => {
  const fresh = await leasedRoom("dev_lease_00002");
  fresh.d1.fail(TRANSIENT);
  await fresh.frame();
  assert.equal(fresh.agent.closed?.code, 1013, "no prior verification, no lease");

  const unknown = await leasedRoom("dev_lease_00003");
  await unknown.frame();
  unknown.d1.fail("boom: something unclassified");
  await unknown.frame();
  assert.equal(unknown.agent.closed?.code, 1013, "unknown errors are never leased");
  assert.equal(unknown.room.isStorageBroken, true);
});

test("contain() and lockdown() terminate immediately while D1 is degraded under a lease", async () => {
  const contained = await leasedRoom("dev_lease_00004");
  await contained.frame();
  contained.d1.fail(TRANSIENT);
  await contained.frame();
  assert.equal(contained.agent.closed, null);
  const tombstone = await signTombstone(ROOM_SECRET, { device_id: "dev_lease_00004", tenant_id: DEFAULT_TENANT, mode: "wipe", contained_at_ms: Date.now() });
  const res = await rpc(contained.room, "dev_lease_00004", "contain", { mode: "wipe", tombstone });
  assert.equal(res.status, 200);
  assert.deepEqual(contained.agent.closed, { code: 4403, reason: "device contained" });
  assert.equal(JSON.parse(contained.agent.sent.at(-1)!).type, "control.wipe");
  // The lease is revoked: a later transient error no longer covers anything.
  assert.equal(await contained.room.authLease.covers(new Error(TRANSIENT)), false);
  // A forged tombstone is refused before any socket work.
  const forged = { ...tombstone, sig: "A".repeat(43) };
  assert.equal((await rpc(contained.room, "dev_lease_00004", "contain", { mode: "wipe", tombstone: forged })).status, 400);

  const locked = await leasedRoom("dev_lease_00005");
  await locked.frame();
  locked.d1.fail(TRANSIENT);
  const lock = await rpc(locked.room, "dev_lease_00005", "lockdown", { epoch: 3 });
  assert.equal(lock.status, 200);
  assert.deepEqual(locked.agent.closed, { code: 4008, reason: "lockdown" });
  assert.deepEqual(JSON.parse(locked.agent.sent.at(-1)!).payload, { epoch: 3 });
  // Unsigned RPCs are rejected.
  const unsigned = await locked.room.fetch(new Request("https://device-room/lockdown?device_id=dev_lease_00005", { method: "POST", body: "{}" }));
  assert.equal(unsigned.status, 401);
});

test("the lease is anchored to the last successful verification and expires after 300 s", async () => {
  let now = 1_000_000;
  const storage = new Map<string, unknown>();
  const kv = {
    get: async (key: string) => storage.get(key),
    put: async (key: string, value: unknown) => void storage.set(key, value),
    delete: async (key: string) => storage.delete(key),
  } as unknown as DurableObjectStorage;
  const lease = new DeviceAuthLease(kv, () => now);
  assert.equal(await lease.covers(new Error(TRANSIENT)), false, "never verified");
  await lease.grant();
  now += DEVICE_AUTH_LEASE_MS - 1;
  assert.equal(await lease.covers(new Error(TRANSIENT)), true);
  assert.equal(await lease.covers(new Error("D1 daily limit exceeded")), true, "quota exhaustion is leased");
  assert.equal(await lease.covers(new Error("no such table: devices")), false, "schema errors are not");
  now += 2;
  assert.equal(await lease.covers(new Error(TRANSIENT)), false, "degraded passes never extend the lease");
  // A hibernated room restores the persisted anchor.
  now = 2_000_000;
  await lease.grant();
  const restored = new DeviceAuthLease(kv, () => now + 1000);
  assert.equal(await restored.covers(new Error(TRANSIENT)), true);
  await restored.revoke();
  assert.equal(await new DeviceAuthLease(kv, () => now + 2000).covers(new Error(TRANSIENT)), false);
});

test("a leased D1 outage never vouches for a session that the same recheck just removed", async () => {
  installWebSocketGlobals();
  const { adapter, store } = openSqlite();
  const seeded = await seedDevice(store, "dev_lease_00007");
  const survivorHash = await sha256Hex(seeded.agentToken);
  // Only the survivor's credential lookup hits a transient D1 error.
  const flaky: SqlDatabase = {
    ...adapter,
    prepare(query: string): SqlStatement {
      const real = adapter.prepare(query);
      return new Proxy(real, {
        get(target, key) {
          if (key === "bind") {
            return (...args: unknown[]) => {
              if (args.includes(survivorHash)) throw new Error(TRANSIENT);
              return target.bind(...args);
            };
          }
          const value = Reflect.get(target, key) as unknown;
          return typeof value === "function" ? (value as (...a: unknown[]) => unknown).bind(target) : value;
        },
      });
    },
  };
  const room = new DeviceRoom(mockState(), { DB: flaky as unknown as D1Database, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ROOM_ISSUER });
  await room.ready;
  room.deviceId = "dev_lease_00007";
  room.router.deviceId = "dev_lease_00007";
  const revoked = mockSocket(attachment("agent", "dev_lease_00007", "ags_revoked", "e".repeat(64)));
  const survivor = mockSocket(attachment("agent", "dev_lease_00007", "ags_survivor", survivorHash));
  for (const [socket, sid] of [[revoked, "ags_revoked"], [survivor, "ags_survivor"]] as const) {
    room.wsSessions.set(socket as unknown as WebSocket, sid);
    room.router.registerSession(socket.attachment!);
  }
  await room.authLease.grant();
  const recheck = (room as unknown as {
    revalidateCredentials(opts: { requireSessionId?: string; allowLease?: boolean }): Promise<{ ok: boolean; error?: string; status?: number }>;
  }).revalidateCredentials.bind(room);

  const verdict = await recheck({ requireSessionId: "ags_revoked", allowLease: true });
  assert.deepEqual(verdict, { ok: false, error: "authorization_revoked", status: 401 });
  assert.deepEqual(revoked.closed, { code: 1008, reason: "authorization revoked" });
  assert.equal(room.router.sessions.has("ags_revoked"), false);
  // The lease still carries the registered survivor through the same outage.
  assert.deepEqual(await recheck({ requireSessionId: "ags_survivor", allowLease: true }), { ok: true });
  assert.equal(survivor.closed, null);
});
