/**
 * #374/#375 owner fresh-passkey authority, end to end through the Worker with
 * real WebAuthn ceremonies: containment needs the manage step-up, the owner
 * can trigger a lockdown, a session that predates the trigger cannot lift it
 * (or act at all), a fresh sign-in can, and the admin read routes, audit
 * export, and WS-time room registration all go through the Worker.
 */
import assert from "node:assert/strict";
import test from "node:test";
import worker, { __setTestStore } from "./index.ts";
import { AuditLedgerDO, verifyAuditExport } from "./audit-ledger.ts";
import { DeviceRoom } from "./device-room.ts";
import { LockdownCoordinatorDO, lockdownCutoffMs, type LockdownRecord } from "./lockdown-coordinator.ts";
import { CookieJar, ISSUER, OWNER_CODE, SESSION_SECRET, SoftAuthenticator, ceremony, ownerEnv, sqliteStore, type Fetch } from "./__tests__/owner-harness.ts";
import { attachment, installWebSocketGlobals, mockSocket, mockState, seedDevice } from "./__tests__/room-harness.ts";
import { kvState, namespaceOf } from "./__tests__/sre-harness.ts";
import type { SqlDatabase, SqlStatement } from "./store.ts";
import { sha256Hex } from "./util.ts";

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

async function setup() {
  installWebSocketGlobals();
  const { store, db } = sqliteStore();
  const adapter = (store as unknown as { db: SqlDatabase }).db;
  await store.ensureBootstrap();
  const rooms = new Map<string, DeviceRoom>();
  const roomFor = (name: string) => {
    let room = rooms.get(name);
    if (!room) {
      room = new DeviceRoom(mockState(), { DB: adapter as unknown as D1Database, SESSION_SECRET, OAUTH_ISSUER: ISSUER });
      rooms.set(name, room);
    }
    return room;
  };
  let coordinatorD1Down = false;
  const coordinatorDb: SqlDatabase = {
    prepare(query: string): SqlStatement {
      if (coordinatorD1Down) throw new Error("D1_ERROR: database unavailable");
      return adapter.prepare(query);
    },
    async batch<T>(statements: SqlStatement[]): Promise<T[]> {
      if (coordinatorD1Down) throw new Error("D1_ERROR: database unavailable");
      return adapter.batch!(statements) as Promise<T[]>;
    },
  };
  const deviceRoom = namespaceOf(roomFor);
  const ledgers = new Map<string, AuditLedgerDO>();
  const auditNs = namespaceOf((scope) => {
    let ledger = ledgers.get(scope);
    if (!ledger) {
      ledger = new AuditLedgerDO(kvState(), { SESSION_SECRET, DB: adapter });
      ledgers.set(scope, ledger);
    }
    return ledger;
  });
  const coordinatorState = kvState();
  const coordinator = new LockdownCoordinatorDO(coordinatorState, { SESSION_SECRET, DEVICE_ROOM: deviceRoom, AUDIT_LEDGER: auditNs, DB: coordinatorDb });
  let coordinatorDown = false;
  const unreachable = { fetch: async (): Promise<Response> => { throw new Error("coordinator unreachable"); } };
  const lockdownNs = namespaceOf(() => (coordinatorDown ? unreachable : coordinator));
  const env = await ownerEnv({ DB: adapter, DEVICE_ROOM: deviceRoom, AUDIT_LEDGER: auditNs, LOCKDOWN_COORDINATOR: lockdownNs });
  __setTestStore(store);
  const fetcher: Fetch = (request) => worker.fetch(request, env as never, ctx);
  return {
    store, db, roomFor, fetcher, coordinatorState,
    setCoordinatorD1Down: (down: boolean) => { coordinatorD1Down = down; },
    setCoordinatorDown: (down: boolean) => { coordinatorDown = down; },
  };
}

function post(fetcher: Fetch, jar: CookieJar, path: string, body: unknown): Promise<Response> {
  return fetcher(new Request(`${ISSUER}${path}`, {
    method: "POST", headers: { origin: ISSUER, "content-type": "application/json", cookie: jar.header() }, body: JSON.stringify(body),
  }));
}

function get(fetcher: Fetch, jar: CookieJar, path: string): Promise<Response> {
  return fetcher(new Request(`${ISSUER}${path}`, { headers: { cookie: jar.header() } }));
}

async function stepUp(fetcher: Fetch, jar: CookieJar, authenticator: SoftAuthenticator): Promise<void> {
  const verified = await ceremony(fetcher, jar, authenticator, "/auth/passkey/manage/step-up", "authenticate");
  assert.equal(verified.status, 200, await verified.clone().text());
}

test("owner fresh passkey governs containment and lockdown; a pre-trigger session cannot lift", async () => {
  const f = await setup();
  const realNow = Date.now;
  try {
    const authenticator = await SoftAuthenticator.create();
    const jar = new CookieJar();
    const registered = await ceremony(f.fetcher, jar, authenticator, "/auth/passkey/register", "register", { owner_code: OWNER_CODE, return_to: "/settings/passkeys" });
    assert.equal(registered.status, 200);
    const admin = await f.store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read ownmesh.admin");

    // A room registers with the coordinator when the Worker accepts its WS upgrade.
    const seededLive = await seedDevice(f.store, "dev_live_000001");
    try {
      await f.fetcher(new Request(`${ISSUER}/v1/devices/dev_live_000001/ws`, {
        headers: { upgrade: "websocket", authorization: `Bearer ${seededLive.agentToken}`, origin: ISSUER },
      }));
    } catch {
      /* node:undici cannot represent the 101 the room answers; registration already happened */
    }
    assert.equal(typeof f.coordinatorState.data.get("room:dev_live_000001"), "number");
    const liveRoom = f.roomFor("dev_live_000001");
    const live = mockSocket(attachment("agent", "dev_live_000001", "ags_live", await sha256Hex(seededLive.agentToken)));
    liveRoom.wsSessions.set(live as unknown as WebSocket, "ags_live");
    liveRoom.router.registerSession(live.attachment!);

    // Containment: a session without the manage step-up is refused; with it, the device is contained.
    await seedDevice(f.store, "dev_owner_00001");
    const unfresh = await post(f.fetcher, jar, "/v1/devices/dev_owner_00001/contain", { mode: "revoke" });
    assert.equal(unfresh.status, 403);
    assert.equal(((await unfresh.json()) as { error: string }).error, "fresh_passkey_required");
    await stepUp(f.fetcher, jar, authenticator);
    const contained = await post(f.fetcher, jar, "/v1/devices/dev_owner_00001/contain", { mode: "revoke" });
    assert.equal(contained.status, 200);
    assert.equal((await f.store.getDevice("dev_owner_00001"))!.revoked, true);

    // Admin read routes through the Worker.
    const status = (await (await get(f.fetcher, jar, "/v2/admin/lockdown")).json()) as { bound: boolean; active: boolean };
    assert.deepEqual([status.bound, status.active], [true, false]);

    // Owner lockdown while the coordinator cannot reach D1: revocation stays pending.
    f.setCoordinatorD1Down(true);
    const locked = await post(f.fetcher, jar, "/v2/admin/lockdown", { reason: "owner drill" });
    assert.equal(locked.status, 200);
    const lockBody = (await locked.json()) as { lockdown: { triggered_by: string; revocation_pending: boolean }; fanout: { sockets_closed: number } };
    assert.deepEqual([lockBody.lockdown.triggered_by, lockBody.lockdown.revocation_pending], ["owner", true]);
    assert.ok(lockBody.fanout.sockets_closed >= 1);
    assert.deepEqual(live.closed, { code: 4008, reason: "lockdown" }, "the WS-registered room was reached");

    // Pre-trigger credentials cannot act during the lockdown.
    const bearer = await f.fetcher(new Request(`${ISSUER}/v2/admin/metrics`, { headers: { authorization: `Bearer ${admin.access_token}` } }));
    assert.equal(((await bearer.json()) as { error: string }).error, "lockdown_active");
    const staleLift = await post(f.fetcher, jar, "/v2/admin/lockdown/lift", {});
    assert.equal(staleLift.status, 403);
    assert.equal(((await staleLift.json()) as { error: string }).error, "session_predates_lockdown");
    const readiness = await f.fetcher(new Request(`${ISSUER}/health/ready`));
    assert.equal(readiness.status, 503);
    assert.equal((await readiness.json() as { lockdown_active: boolean }).lockdown_active, true);
    const staleContain = await post(f.fetcher, jar, "/v1/devices/dev_live_000001/contain", { mode: "wipe" });
    assert.equal(((await staleContain.json()) as { error: string }).error, "session_predates_lockdown");

    // A fresh sign-in (sign-in and step-up stay open during lockdown) can read, export, and lift.
    const record = await f.coordinatorState.storage.get<LockdownRecord>("lockdown");
    assert.ok(record?.triggered_at_ms);
    const recoveryTime = lockdownCutoffMs(record.triggered_at_ms) + 1;
    Date.now = () => Math.max(realNow(), recoveryTime);
    const freshJar = new CookieJar();
    const signedIn = await ceremony(f.fetcher, freshJar, authenticator, "/auth/passkey", "authenticate", { return_to: "/settings/passkeys" });
    assert.equal(signedIn.status, 200);
    await stepUp(f.fetcher, freshJar, authenticator);
    const exported = await get(f.fetcher, freshJar, "/v2/admin/audit/export");
    assert.equal(exported.status, 200);
    const verdict = await verifyAuditExport(SESSION_SECRET, await exported.text());
    assert.deepEqual(verdict.ok && verdict.entries.map((e) => e.kind), ["device.contained"]);
    const deployment = await get(f.fetcher, freshJar, "/v2/admin/audit/export?scope=deployment");
    assert.equal(deployment.status, 200);
    const sealed = await verifyAuditExport(SESSION_SECRET, await deployment.text());
    assert.deepEqual(sealed.ok && sealed.entries.map((e) => e.kind), ["lockdown.triggered"]);
    assert.equal(f.db.prepare("SELECT COUNT(*) AS n FROM audit_ledger_checkpoints").get()?.n, 2);
    const pending = await post(f.fetcher, freshJar, "/v2/admin/lockdown/lift", {});
    assert.equal(pending.status, 409, "lift waits for the pre-trigger revocation");
    f.setCoordinatorD1Down(false);
    const lifted = await post(f.fetcher, freshJar, "/v2/admin/lockdown/lift", {});
    assert.equal(lifted.status, 200);
    assert.equal(await f.store.getAccess(admin.access_token), null, "pre-lockdown bearer revoked before lift");
    assert.equal((await get(f.fetcher, jar, "/v2/admin/lockdown")).status, 401, "pre-lockdown owner session revoked before lift");
    const after = (await (await get(f.fetcher, freshJar, "/v2/admin/lockdown")).json()) as { active: boolean };
    assert.equal(after.active, false);
  } finally {
    Date.now = realNow;
    __setTestStore(null);
  }
});

async function errorOf(res: Response): Promise<[number, string]> {
  return [res.status, ((await res.json()) as { error: string }).error];
}

test("during lockdown, passkey management is closed and pre-trigger or undatable sessions cannot step up", async () => {
  const f = await setup();
  const realNow = Date.now;
  try {
    const authenticator = await SoftAuthenticator.create();
    const jar = new CookieJar();
    const registered = await ceremony(f.fetcher, jar, authenticator, "/auth/passkey/register", "register", { owner_code: OWNER_CODE, return_to: "/settings/passkeys" });
    assert.equal(registered.status, 200);
    await stepUp(f.fetcher, jar, authenticator);
    f.setCoordinatorD1Down(true);
    const locked = await post(f.fetcher, jar, "/v2/admin/lockdown", { reason: "drill" });
    assert.equal(((await locked.json()) as { lockdown: { revocation_pending: boolean } }).lockdown.revocation_pending, true);

    // Passkey management and recovery-code minting are gated outright, even for the owner's cookie.
    assert.deepEqual(await errorOf(await get(f.fetcher, jar, "/settings/passkeys")), [503, "lockdown_active"]);
    for (const path of ["/auth/passkey/manage/add/options", "/auth/passkey/manage/add/verify", "/auth/passkey/manage/rename",
      "/auth/passkey/manage/delete", "/auth/passkey/recovery/generate", "/auth/passkey/register/options"]) {
      assert.deepEqual(await errorOf(await post(f.fetcher, jar, path, {})), [503, "lockdown_active"], path);
    }
    // Step-up and revoke-all stay reachable, but never for a session opened before the trigger.
    for (const path of ["/auth/passkey/manage/step-up/options", "/auth/passkey/manage/step-up/verify", "/auth/sessions/revoke-all"]) {
      assert.deepEqual(await errorOf(await post(f.fetcher, jar, path, {})), [403, "session_predates_lockdown"], path);
      assert.deepEqual(await errorOf(await post(f.fetcher, new CookieJar(), path, {})), [401, "unauthorized"], `${path} without a session`);
    }

    // A post-trigger sign-in can step up.
    const record = await f.coordinatorState.storage.get<LockdownRecord>("lockdown");
    assert.ok(record?.triggered_at_ms);
    const recoveryTime = lockdownCutoffMs(record.triggered_at_ms) + 1;
    Date.now = () => Math.max(realNow(), recoveryTime);
    const freshJar = new CookieJar();
    assert.equal((await ceremony(f.fetcher, freshJar, authenticator, "/auth/passkey", "authenticate", {})).status, 200);
    await stepUp(f.fetcher, freshJar, authenticator);

    // A session whose created_at cannot be parsed is treated as pre-trigger everywhere.
    const undatedJar = new CookieJar();
    assert.equal((await ceremony(f.fetcher, undatedJar, authenticator, "/auth/passkey", "authenticate", {})).status, 200);
    f.db.prepare(`UPDATE owner_sessions SET created_at = 'not-a-date' WHERE id = (SELECT id FROM owner_sessions ORDER BY rowid DESC LIMIT 1)`).run();
    assert.deepEqual(await errorOf(await get(f.fetcher, undatedJar, "/v2/admin/lockdown")), [403, "session_predates_lockdown"]);
    assert.deepEqual(await errorOf(await post(f.fetcher, undatedJar, "/auth/passkey/manage/step-up/options", {})), [403, "session_predates_lockdown"]);

    // Lift re-reads the coordinator; an outage there is a structured 503, never a stale answer or a 500.
    // The clock is frozen so the route's 1 s cached read stays warm and only lift's fresh read fails.
    const frozen = Date.now();
    Date.now = () => frozen;
    assert.equal((await get(f.fetcher, freshJar, "/v2/admin/lockdown")).status, 200, "the dated fresh session is unaffected");
    f.setCoordinatorDown(true);
    assert.deepEqual(await errorOf(await post(f.fetcher, freshJar, "/v2/admin/lockdown/lift", {})), [503, "lockdown_state_unavailable"]);
    // The failed read evicted the cache, so the gate fails closed at once.
    assert.deepEqual(await errorOf(await post(f.fetcher, freshJar, "/auth/passkey/manage/step-up/options", {})), [503, "lockdown_state_unavailable"]);
  } finally {
    Date.now = realNow;
    __setTestStore(null);
  }
});
