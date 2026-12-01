/**
 * #374 stolen-device containment, end to end through the Worker on the
 * sqlite-backed SqlStore (so migration 0027 and the D1 batch really run):
 * atomic revocation, DeviceRoom `control.wipe` + 4403, 410 Gone tombstone on
 * reconnect (Worker and room), signed wipe-ack, idempotent retry, poisoned
 * batch, and an unreachable room.
 */
import assert from "node:assert/strict";
import test from "node:test";
import worker, { __setTestStore } from "./index.ts";
import { DeviceRoom } from "./device-room.ts";
import { verifyTombstone, wipeAckMessage, type Tombstone } from "./tombstone.ts";
import { CookieJar, ISSUER, OWNER_CODE, SoftAuthenticator, ceremony, ownerEnv, sqliteStore } from "./__tests__/owner-harness.ts";
import { attachment, installWebSocketGlobals, mockSocket, mockState, ROOM_SECRET } from "./__tests__/room-harness.ts";
import { ed25519Key, namespaceOf } from "./__tests__/sre-harness.ts";
import type { SqlDatabase, SqlStore } from "./store.ts";
import { internalDoHeaders, sha256Hex } from "./util.ts";

const ctx = { waitUntil: () => undefined } as unknown as ExecutionContext;

async function fixture() {
  installWebSocketGlobals();
  const { store, db } = sqliteStore();
  const adapter = (store as unknown as { db: SqlDatabase }).db;
  await store.ensureBootstrap();
  const cli = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read ownmesh.device");
  const admin = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read ownmesh.admin");
  const key = await ed25519Key();
  const sockets: ReturnType<typeof mockSocket>[] = [];
  const state = mockState(sockets);
  const room = new DeviceRoom(state, { DB: adapter as unknown as D1Database, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ISSUER });
  await room.ready;
  const auditEvents: Array<{ kind: string; scope: string }> = [];
  const auditLedger = namespaceOf((scope) => ({
    fetch: async (request: Request) => {
      const { kind } = await request.json() as { kind: string };
      auditEvents.push({ kind, scope });
      return new Response(null, { status: 204 });
    },
  }));
  const env = await ownerEnv({
    AUDIT_LEDGER: auditLedger, DB: adapter, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ISSUER,
    DEVICE_ROOM: namespaceOf(() => room),
  });
  const fetcher = (request: Request) => worker.fetch(request, env, ctx);
  __setTestStore(store);
  return { store, db, adapter, cli, admin, key, room, state, env, fetcher, auditEvents };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;

async function enroll(f: Fixture, name: string): Promise<{ deviceId: string; agentToken: string }> {
  const res = await worker.fetch(new Request(`${ISSUER}/v1/devices/enroll`, {
    method: "POST",
    headers: { authorization: `Bearer ${f.cli.access_token}`, "content-type": "application/json" },
    body: JSON.stringify({ name, hostname: name, public_key: f.key.publicHex }),
  }), f.env as never, ctx);
  assert.equal(res.status, 201);
  const { device_id: deviceId } = (await res.json()) as { device_id: string };
  f.db.prepare(`UPDATE devices SET status = 'active' WHERE id = ?`).run(deviceId);
  const device = (await f.store.getDevice(deviceId))!;
  const credential = await (f.store as SqlStore).issueDeviceCredential(device);
  return { deviceId, agentToken: credential.token };
}

function contain(f: Fixture, deviceId: string, body: unknown, env = f.env, token = f.admin.access_token): Promise<Response> {
  return worker.fetch(new Request(`${ISSUER}/v1/devices/${deviceId}/contain`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  }), env as never, ctx);
}

async function ownerContain(f: Fixture, deviceId: string, body: unknown): Promise<Response> {
  const authenticator = await SoftAuthenticator.create(ISSUER, new URL(ISSUER).hostname);
  const jar = new CookieJar();
  const registered = await ceremony(f.fetcher, jar, authenticator, "/auth/passkey/register", "register", { owner_code: OWNER_CODE });
  assert.equal(registered.status, 200, await registered.clone().text());
  const stepped = await ceremony(f.fetcher, jar, authenticator, "/auth/passkey/manage/step-up", "authenticate");
  assert.equal(stepped.status, 200, await stepped.clone().text());
  return f.fetcher(new Request(`${ISSUER}/v1/devices/${deviceId}/contain`, {
    method: "POST",
    headers: { origin: ISSUER, cookie: jar.header(), "content-type": "application/json" },
    body: JSON.stringify(body),
  }));
}

function wsConnect(f: Fixture, deviceId: string, agentToken: string): Promise<Response> {
  return worker.fetch(new Request(`${ISSUER}/v1/devices/${deviceId}/ws`, {
    headers: { upgrade: "websocket", authorization: `Bearer ${agentToken}`, origin: ISSUER },
  }), f.env as never, ctx);
}

test("POST /v1/devices/:id/contain (wipe) revokes atomically, wipes the live agent with 4403, and tombstones reconnects", async () => {
  const f = await fixture();
  try {
    const { deviceId, agentToken } = await enroll(f, "stolen-laptop");
    await f.store.putGrant({ id: "grt_dev", tenant_id: "ten_default", principal_id: "prin_dev", capability: "fs.read", resource: deviceId, created_at: new Date().toISOString() });
    await f.store.putGrant({ id: "grt_other", tenant_id: "ten_default", principal_id: "prin_dev", capability: "fs.read", resource: "dev_other", created_at: new Date().toISOString() });
    const agent = mockSocket(attachment("agent", deviceId, "ags_live", await sha256Hex(agentToken)));
    f.room.wsSessions.set(agent as unknown as WebSocket, "ags_live");
    f.room.router.registerSession(agent.attachment!);

    assert.equal((await contain(f, deviceId, { mode: "wipe" }, f.env, f.cli.access_token)).status, 403, "ownmesh.admin is required");
    assert.equal((await contain(f, deviceId, { mode: "nuke" })).status, 400);

    assert.equal((await contain(f, deviceId, { mode: "wipe" })).status, 403, "admin bearer cannot wipe");
    const res = await ownerContain(f, deviceId, { mode: "wipe", reason: "laptop stolen at airport" });
    assert.equal(res.status, 200);
    const body = (await res.json()) as { tombstone: Tombstone; revoked: Record<string, number>; room: { delivered: boolean; sockets_closed: number } };
    assert.equal(await verifyTombstone(ROOM_SECRET, body.tombstone), true);
    assert.deepEqual(body.room, { delivered: true, sockets_closed: 1 });
    assert.deepEqual(body.revoked, { devices: 1, device_credentials: 1, grants: 1, oauth_tokens: 1 });

    // D1: device, credential, device-bound grant, and the enrolling CLI refresh family are gone.
    assert.equal((await f.store.getDevice(deviceId))!.revoked, true);
    assert.equal(await f.store.getDeviceCredential(agentToken), null);
    assert.deepEqual((await f.store.listGrants("prin_dev")).map((g) => g.id), ["grt_other"]);
    assert.equal(await f.store.getAccess(f.cli.access_token), null, "the CLI credential that enrolled the device is revoked");
    assert.ok(await f.store.getAccess(f.admin.access_token), "unrelated credentials stay valid");
    const family = f.db.prepare(`SELECT 1 AS hit FROM revoked_refresh_families WHERE refresh_family = ?`).get(f.cli.refresh_family);
    assert.ok(family);

    // Live agent: signed control.wipe frame, then close 4403.
    const frame = JSON.parse(agent.sent.at(-1)!) as { type: string; payload: { tombstone: Tombstone; reason: string } };
    assert.equal(frame.type, "control.wipe");
    assert.deepEqual(frame.payload.tombstone, body.tombstone);
    assert.equal(frame.payload.reason, "laptop stolen at airport");
    assert.deepEqual(agent.closed, { code: 4403, reason: "device contained" });
    assert.equal(f.room.wsSessions.size, 0);

    // Reconnect through the Worker: 410 Gone + the same signed tombstone.
    const reconnect = await wsConnect(f, deviceId, agentToken);
    assert.equal(reconnect.status, 410);
    assert.deepEqual(((await reconnect.json()) as { tombstone: Tombstone }).tombstone, body.tombstone);
    // The room only discloses a stored tombstone to an authenticated agent context.
    const roomUrl = `https://device-room/ws?device_id=${deviceId}`;
    const unsigned = await f.room.fetch(new Request(roomUrl, { headers: { upgrade: "websocket" } }));
    assert.equal(unsigned.status, 401);
    for (const [role, expected] of [["agent", 410], ["client", 403]] as const) {
      const headers = await internalDoHeaders(ROOM_SECRET, {
        op: "ws", device_id: deviceId, tenant_id: "ten_default", principal_id: "prin_dev", role, method: "GET", path: "/ws",
      }, { upgrade: "websocket" });
      const roomWs = await f.room.fetch(new Request(`${roomUrl}&role=${role}`, { headers }));
      assert.equal(roomWs.status, expected);
      assert.equal(Object.hasOwn(await roomWs.json(), "tombstone"), role === "agent");
    }

    const retry = await contain(f, deviceId, { mode: "revoke" });
    assert.equal(retry.status, 403, "a revoke retry cannot deliver an existing wipe via an admin bearer");

    // Signed wipe acknowledgment.
    const ack = async (signature: string, ackedAt: number) => worker.fetch(new Request(`${ISSUER}/v1/devices/${deviceId}/wipe-ack`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ acked_at_ms: ackedAt, tombstone_sig: body.tombstone.sig, signature }),
    }), f.env as never, ctx);
    const ackedAt = body.tombstone.contained_at_ms + 1000;
    const forged = await (await ed25519Key()).sign(wipeAckMessage(deviceId, body.tombstone.sig, ackedAt));
    assert.equal((await ack(forged, ackedAt)).status, 401);
    const signed = await f.key.sign(wipeAckMessage(deviceId, body.tombstone.sig, ackedAt));
    const attempts = await Promise.all([ack(signed, ackedAt), ack(signed, ackedAt)]);
    assert.deepEqual(attempts.map((response) => response.status), [200, 200]);
    const results = await Promise.all(attempts.map((response) => response.json() as Promise<{ already_acked: boolean }>));
    assert.deepEqual(results.map((result) => result.already_acked).sort(), [false, true]);
    assert.deepEqual(f.auditEvents.filter(({ kind }) => kind === "device.wipe_acked"), [
      { kind: "device.wipe_acked", scope: "tenant:ten_default" },
    ]);
    const row = f.db.prepare(`SELECT wipe_acked_at_ms FROM device_containment WHERE device_id = ?`).get(deviceId) as { wipe_acked_at_ms: number };
    assert.equal(row.wipe_acked_at_ms, ackedAt);
    assert.equal(((await (await ack(signed, ackedAt)).json()) as { already_acked: boolean }).already_acked, true);
  } finally {
    __setTestStore(null);
  }
});

test("containment batch is all-or-nothing, and an unreachable room is reported for retry", async () => {
  const f = await fixture();
  try {
    const { deviceId, agentToken } = await enroll(f, "spare");
    const poisoned = {
      ...f.env,
      DB: { prepare: (q: string) => f.adapter.prepare(q), batch: async () => { throw new Error("D1_ERROR: batch aborted"); } },
    };
    const failed = await contain(f, deviceId, { mode: "revoke" }, poisoned);
    assert.equal(failed.status, 503);
    assert.equal(((await failed.json()) as { contained: boolean }).contained, false);
    assert.equal((await f.store.getDevice(deviceId))!.revoked, false, "nothing revoked when the batch fails");
    assert.ok(await f.store.getDeviceCredential(agentToken));
    assert.equal(f.db.prepare(`SELECT COUNT(*) AS n FROM device_containment`).get()!.n, 0);

    const unreachable = { ...f.env, DEVICE_ROOM: namespaceOf(() => ({ fetch: async () => { throw new Error("room down"); } })) };
    const pending = await contain(f, deviceId, { mode: "revoke" }, unreachable);
    assert.equal(pending.status, 202);
    const pendingBody = (await pending.json()) as { next_action: string; room: { delivered: boolean } };
    assert.deepEqual([pendingBody.next_action, pendingBody.room.delivered], ["retry_contain", false]);
    assert.equal((await f.store.getDevice(deviceId))!.revoked, true, "D1 containment committed");

    // Escalating revoke → wipe re-signs the tombstone; the retry reaches the room.
    const escalated = await ownerContain(f, deviceId, { mode: "wipe" });
    assert.equal(escalated.status, 200);
    assert.equal(((await escalated.json()) as { tombstone: Tombstone }).tombstone.mode, "wipe");
  } finally {
    __setTestStore(null);
  }
});

test("a contained device's tombstone is disclosed only to that device's own agent credential", async () => {
  const f = await fixture();
  try {
    const { deviceId, agentToken } = await enroll(f, "contained-host");
    const other = await enroll(f, "bystander-host");
    const contained = await ownerContain(f, deviceId, { mode: "wipe" });
    assert.equal(contained.status, 200);
    const { tombstone } = (await contained.json()) as { tombstone: Tombstone };

    const connect = (token: string | null, role = "agent") => worker.fetch(new Request(`${ISSUER}/v1/devices/${deviceId}/ws?role=${role}`, {
      headers: { upgrade: "websocket", origin: ISSUER, ...(token ? { authorization: `Bearer ${token}` } : {}) },
    }), f.env as never, ctx);
    for (const [label, res] of [
      ["no bearer", await connect(null)],
      ["forged bearer", await connect("x".repeat(40))],
      ["another device's live credential", await connect(other.agentToken)],
      ["admin bearer as client", await connect(f.admin.access_token, "client")],
      ["own credential as client", await connect(agentToken, "client")],
    ] as const) {
      assert.equal(res.status, 403, label);
      assert.deepEqual(await res.json(), { error: "device_not_active" }, `${label}: no containment metadata`);
    }

    const own = await connect(agentToken);
    assert.equal(own.status, 410);
    const body = (await own.json()) as { error: string; tombstone: Tombstone };
    assert.equal(body.error, "device_contained");
    assert.deepEqual(body.tombstone, tombstone);
    assert.equal(await verifyTombstone(ROOM_SECRET, body.tombstone), true);
  } finally {
    __setTestStore(null);
  }
});
