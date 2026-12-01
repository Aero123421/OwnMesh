import assert from "node:assert/strict";
import test from "node:test";
import { DeviceRoom, ROOM_STATE_STORAGE_KEY, type PersistedRoomState } from "./device-room.ts";
import { mockState, openSqlite, ROOM_SECRET, seedDevice } from "./__tests__/room-harness.ts";
import { nowIso } from "./util.ts";

test("expired DeviceRoom work persists in bounded chunks and remains scheduled until drained", async () => {
  let queries = 0;
  const { adapter, store } = openSqlite(() => { queries += 1; });
  const { device } = await seedDevice(store, "dev_expiry_batch");
  const pending: PersistedRoomState["pending"] = [];
  const created = Date.now() - 3_600_000;
  for (let i = 0; i < 36; i++) {
    const id = `op_expiry_${i}`;
    await store.putMcpOperation({
      operation_id: id, tenant_id: device.tenant_id, principal_id: device.principal_id, device_id: device.id,
      tool: "ownmesh_fs_read", status: "pending", summary: "routed", data: {}, truncated: false,
      next_cursor: null, approval_required: false, warnings: [], correlation_id: id,
      expires_at: nowIso(created + 60_000), policy_authority: "ownmesh_device",
      created_at: nowIso(created), updated_at: nowIso(created),
    });
    pending.push({
      correlation_id: id, type: "ownmesh_fs_read", from_session: "http_client",
      created_at: created, expires_at: nowIso(created + 60_000), payload: { operation_id: id },
    });
  }
  const snapshot = new Map<string, unknown>([[ROOM_STATE_STORAGE_KEY, {
    v: 1, device_id: device.id, seqOut: 0, ingressGuards: {}, pending,
  } satisfies PersistedRoomState]]);
  const state = mockState([], snapshot);
  let alarmAt: number | null = null;
  state.storage.setAlarm = async (when) => { alarmAt = typeof when === "number" ? when : when.getTime(); };
  state.storage.deleteAlarm = async () => { alarmAt = null; };

  const room = new DeviceRoom(state, { DB: adapter as unknown as D1Database, SESSION_SECRET: ROOM_SECRET });
  await room.ready;
  for (const before of [36, 31, 26, 21, 16, 11, 6, 1]) {
    assert.equal(room.router.pending.size, before);
    assert.ok(alarmAt !== null && alarmAt <= Date.now());
    queries = 0;
    await room.alarm();
    assert.ok(queries < 50, "expiry pass leaves capacity under the D1 invocation limit");

    const durable = snapshot.get(ROOM_STATE_STORAGE_KEY) as PersistedRoomState;
    const remaining = Math.max(0, before - 5);
    assert.equal(durable.pending.length, remaining);
    assert.equal(room.router.pending.size, remaining);
    assert.equal(room.isStorageBroken, false);
    assert.equal((await store.getMcpOperation(pending[36 - remaining - 1]!.correlation_id))?.status, "failed");
    if (remaining > 0) {
      assert.equal((await store.getMcpOperation(durable.pending[0]!.correlation_id))?.status, "pending");
    }
  }
  assert.equal(alarmAt, null);
  assert.equal(state.puts, 8);
});
