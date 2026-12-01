/**
 * Issue #224 plan F (P2): operation authority facade, tenant-sharded durable
 * log, hybrid cutover fallback, and the OperationRoom endpoint.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { DeviceOperationLog, InMemoryDeviceOpStorage } from "./device-op-store.ts";
import {
  D1OperationStore,
  HybridOperationStore,
  OperationRoomStore,
  createOperationStoreResolver,
  resolveOperationStoreMode,
} from "./operation-store.ts";
import { MemoryStore } from "./store.ts";
import { internalDoHeaders } from "./util.ts";
import { applyMcpOperationResult, OperationRoom } from "./device-room.ts";

const OP_SECRET = "test-session-secret-for-op-room-00000000";

function makeOp(id: string, key = `idem_${id}`) {
  const stamp = new Date().toISOString();
  return {
    operation_id: id,
    tenant_id: "ten_ops",
    principal_id: "prin_ops",
    device_id: "dev_ops",
    tool: "ownmesh_command_run",
    status: "pending",
    summary: "probe",
    data: {},
    truncated: false,
    next_cursor: null,
    approval_required: false,
    warnings: [],
    correlation_id: id,
    payload_hash: "ph_ops",
    idempotency_key: key,
    policy_authority: "ownmesh_device" as const,
    created_at: stamp,
    updated_at: stamp,
  };
}

test("resolveOperationStoreMode fails safe to d1", () => {
  assert.equal(resolveOperationStoreMode({}), "d1");
  assert.equal(resolveOperationStoreMode({ OWNMESH_OPERATION_STORE: "device_do" }), "device_do");
  assert.equal(resolveOperationStoreMode({ OWNMESH_OPERATION_STORE: "DEVICE_DO" }), "d1");
  assert.equal(resolveOperationStoreMode({ OWNMESH_OPERATION_STORE: "bogus" }), "d1");
});

test("D1OperationStore mirrors the base store exactly", async () => {
  const base = new MemoryStore();
  await base.ensureBootstrap();
  const ops = new D1OperationStore(base);
  assert.equal(ops.backend, "d1");
  await ops.put(makeOp("op_d1_1"));
  assert.equal((await ops.get("op_d1_1"))?.status, "pending");
  const claimed = await ops.claim(makeOp("op_d1_2"));
  assert.equal(claimed.outcome, "created");
  const again = await ops.claim(makeOp("op_d1_2"));
  assert.equal(again.outcome, "existing");
  const terminal = await ops.transition("op_d1_2", { status: "completed", summary: "done" }, ["pending"]);
  assert.equal(terminal?.status, "completed");
  assert.equal(await ops.transition("op_d1_2", { status: "failed" }, ["pending"]), null);
  const byIdem = await ops.getByIdempotency({
    principalId: "prin_ops",
    tenantId: "ten_ops",
    deviceId: "dev_ops",
    idempotencyKey: "idem_op_d1_2",
  });
  assert.equal(byIdem?.operation_id, "op_d1_2");
  assert.equal((await ops.getByCorrelation("op_d1_2"))?.operation_id, "op_d1_2");
  const wide = await ops.update("op_d1_1", { summary: "wide", device_id: "dev_ops" }, ["pending"]);
  assert.equal(wide?.summary, "wide");
});

test("DeviceOperationLog enforces claim, CAS, quota, and tombstones", async () => {
  const storage = new InMemoryDeviceOpStorage();
  const log = new DeviceOperationLog(storage, 2);
  const created = await log.claim(makeOp("op_do_1"));
  assert.equal(created.outcome, "created");
  const existing = await log.claim(makeOp("op_do_1"));
  assert.equal(existing.outcome, "existing");
  assert.equal(existing.op.operation_id, "op_do_1");
  // Second key fills the quota of 2.
  await log.claim(makeOp("op_do_2"));
  await assert.rejects(log.claim(makeOp("op_do_3")), /mcp_operation_quota_exceeded/);
  // Narrow CAS wins once, then loses.
  const terminal = await log.transition("op_do_1", "ten_ops", { status: "completed" }, ["pending"]);
  assert.equal(terminal?.status, "completed");
  assert.equal(await log.transition("op_do_1", "ten_ops", { status: "failed" }, ["pending"]), null);
  assert.equal(await log.transition("op_missing", "ten_ops", { status: "failed" }), null);
  // Identity binding survives transitions.
  assert.equal((await log.get("op_do_1", "ten_ops"))?.idempotency_key, "idem_op_do_1");
  // put() is create-only.
  await assert.rejects(log.put(makeOp("op_do_1")), /mcp_operation_exists/);
});

test("DeviceOperationLog prune mirrors retention semantics", async () => {
  const storage = new InMemoryDeviceOpStorage();
  const log = new DeviceOperationLog(storage, 100);
  const old = new Date(Date.now() - 40 * 24 * 60 * 60 * 1000).toISOString();
  // Expired keyed terminal -> tombstone receipt.
  await log.put({ ...makeOp("op_old_keyed"), status: "completed", created_at: old, updated_at: old });
  // Expired keyless terminal -> deleted.
  await log.put({
    ...makeOp("op_old_keyless", ""),
    status: "failed",
    created_at: old,
    updated_at: old,
    idempotency_key: null,
  });
  // Fresh row untouched.
  await log.put(makeOp("op_fresh"));
  const stats = await log.prune("ten_ops");
  assert.equal(stats.compacted, 1);
  assert.equal(stats.deleted, 1);
  assert.equal((await log.get("op_old_keyed", "ten_ops"))?.status, "tombstone");
  assert.equal(await log.get("op_old_keyless", "ten_ops"), null);
  assert.equal((await log.get("op_fresh", "ten_ops"))?.status, "pending");
  // Closed-window tombstone no longer owns its key.
  const aged = (await log.get("op_old_keyed", "ten_ops"))!;
  assert.ok(aged.idempotency_key);
  // Expire the tombstone itself, then prune again.
  storage.rows.set(`dxop:v1:ten_ops:op_old_keyed`, {
    ...aged,
    updated_at: new Date(Date.now() - 40 * 24 * 60 * 60 * 1000).toISOString(),
  });
  const second = await log.prune("ten_ops");
  assert.equal(second.deleted, 1);
  assert.equal(
    await log.getByIdempotency({
      principalId: "prin_ops",
      tenantId: "ten_ops",
      deviceId: "dev_ops",
      idempotencyKey: aged.idempotency_key!,
    }),
    null,
  );
});

test("retention resumes after the first page across wakes, including both index families", async () => {
  const storage = new InMemoryDeviceOpStorage();
  const tenant = "ten_ops";
  const log = new DeviceOperationLog(storage, 100);
  for (let index = 0; index < 32; index += 1) {
    await log.put(makeOp(`op_a_${String(index).padStart(2, "0")}`));
  }
  const expired = makeOp("op_z");
  await log.put({ ...expired, status: "completed", updated_at: "2000-01-01T00:00:00.000Z" });
  const danglingIdem = "dxidem:v1:ten_ops\0prin_ops\0dev_ops\0zz";
  const danglingCorr = "dxcorr:v1:ten_ops:zz";
  await storage.put(danglingIdem, "missing");
  await storage.put(danglingCorr, "missing");
  const first = await log.prune(tenant, Date.now(), 32);
  assert.deepEqual(first, { deleted: 0, compacted: 0, indexesReaped: 0, needsFollowup: true });

  const woken = new DeviceOperationLog(storage, 100);
  const second = await woken.prune(tenant, Date.now(), 32);
  assert.equal(second.compacted, 1);
  assert.equal(second.indexesReaped, 2);
  assert.equal(await storage.get(danglingIdem), undefined);
  assert.equal(await storage.get(danglingCorr), undefined);
  assert.equal((await woken.get(expired.operation_id, tenant))?.status, "tombstone");
});

test("HybridOperationStore falls back to D1 for pre-cutover rows", async () => {
  const base = new MemoryStore();
  await base.ensureBootstrap();
  await base.putMcpOperation(makeOp("op_legacy_1"));
  const d1 = new D1OperationStore(base);
  const roomStorage = new InMemoryDeviceOpStorage();
  const roomLog = new DeviceOperationLog(roomStorage, 100);
  // Fake primary that only speaks the room log for one tenant.
  const primary = {
    backend: "operation-room" as const,
    claim: (op: ReturnType<typeof makeOp>) => roomLog.claim(op),
    get: (id: string) => roomLog.get(id, "ten_ops"),
    getByIdempotency: (opts: { principalId: string; tenantId: string; deviceId: string; idempotencyKey: string }) =>
      roomLog.getByIdempotency(opts),
    getByCorrelation: (correlationId: string) => roomLog.getByCorrelation(correlationId, "ten_ops"),
    put: (op: ReturnType<typeof makeOp>) => roomLog.put(op),
    transition: (
      id: string,
      transition: { status: string },
      from?: string[],
    ) => roomLog.transition(id, "ten_ops", transition, from),
    update: (
      id: string,
      patch: Partial<ReturnType<typeof makeOp>>,
      from?: string[],
      expected?: Record<string, unknown>,
    ) => roomLog.update(id, "ten_ops", patch, from, expected),
  };
  const hybrid = new HybridOperationStore(primary, d1, "ten_ops", Date.now() + 60_000);
  // Pre-cutover row visible through the hybrid.
  assert.equal((await hybrid.get("op_legacy_1"))?.status, "pending");
  // Claim with a D1-owned key converges without a room write.
  const converged = await hybrid.claim(makeOp("op_legacy_1"));
  assert.equal(converged.outcome, "existing");
  assert.equal(converged.op.operation_id, "op_legacy_1");
  assert.equal(roomStorage.rows.size, 0);
  // In-flight terminal write at cutover time lands on D1 via fallback.
  const terminal = await hybrid.transition("op_legacy_1", { status: "completed" }, ["pending"]);
  assert.equal(terminal?.status, "completed");
  // New keys go to the room.
  const created = await hybrid.claim(makeOp("op_room_1"));
  assert.equal(created.outcome, "created");
  assert.ok(roomStorage.rows.size > 0);
});

test("resolver routes by mode, bindings, and cutover cursor", async () => {
  const base = new MemoryStore();
  const d1Only = createOperationStoreResolver({}, base);
  assert.equal(d1Only.mode, "d1");
  assert.equal((await d1Only.forTenant("ten_ops", "prin_ops")).auditCovered, false);

  const noBindings = createOperationStoreResolver({ OWNMESH_OPERATION_STORE: "device_do" }, base);
  assert.equal(noBindings.mode, "device_do");
  // A tenant with no cutover still uses D1.
  assert.equal((await noBindings.forTenant("ten_ops", "prin_ops")).auditCovered, false);

  const fakeRoom = { idFromName: () => ({}), get: () => ({ fetch: async () => new Response("{}") }) };
  const roomEnv = {
    OWNMESH_OPERATION_STORE: "device_do",
    OPERATION_ROOM: fakeRoom,
    SESSION_SECRET: OP_SECRET,
  };
  const resolver = createOperationStoreResolver(roomEnv, base);
  // No cutover cursor -> D1 authority.
  const before = await resolver.forTenant("ten_ops", "prin_ops");
  assert.equal(before.ops.backend, "d1");
  assert.equal(before.auditCovered, false);
  // A completed cutover takes effect immediately.
  await base.setOperationStoreCutover("ten_cut", new Date().toISOString());
  await assert.rejects(noBindings.forTenant("ten_cut", "prin_ops"), /operation_room_unavailable/);
  const after = await resolver.forTenant("ten_cut", "prin_ops");
  assert.equal(after.ops.backend, "operation-room");
  assert.equal(after.auditCovered, true);
  // Explicit per-tenant escape hatch back to D1.
  await base.setOperationStoreCutover("ten_escape", "d1");
  const escaped = await resolver.forTenant("ten_escape", "prin_ops");
  assert.equal(escaped.ops.backend, "d1");
  assert.equal(escaped.auditCovered, false);
});

test("a cancellation fence ignores stale running and approval replies but accepts a terminal result", async () => {
  const store = new MemoryStore();
  const op = { ...makeOp("op_cancelling"), status: "cancel_requested", workspace_id: null };
  const ops = new D1OperationStore(store);
  await ops.put(op);
  const apply = (payload: Record<string, unknown>) => applyMcpOperationResult(ops, store, {
    operationId: op.operation_id, correlationId: op.correlation_id, deviceId: op.device_id, payload,
  });
  for (const payload of [{ status: "running" }, { status: "failed", error: { code: "OWNMESH_E_APPROVAL_REQUIRED" } }]) {
    assert.deepEqual(await apply(payload), { ok: false, error: "cas_conflict" });
    assert.equal((await ops.get(op.operation_id))?.status, "cancel_requested");
  }
  assert.equal((await apply({ status: "cancelled" })).ok, true);
  assert.equal((await ops.get(op.operation_id))?.status, "cancelled");
});

test("cutover read errors and operation-room failures do not select D1", async () => {
  const base = new MemoryStore();
  const pending = makeOp("op_post_cutover");
  await base.putMcpOperation(pending);
  const marker = "2000-01-01T00:00:00.000Z";
  let roomDown = true;
  const env = {
    OWNMESH_OPERATION_STORE: "device_do",
    SESSION_SECRET: OP_SECRET,
    OPERATION_ROOM: {
      idFromName: () => ({}),
      get: () => ({ fetch: async () => roomDown ? new Response("unavailable", { status: 503 }) : new Response("{}") }),
    },
  };
  const resolver = createOperationStoreResolver(env, base);
  assert.equal((await resolver.forTenant(pending.tenant_id, pending.principal_id)).ops.backend, "d1");
  await base.setOperationStoreCutover(pending.tenant_id, marker);
  const { ops } = await resolver.forTenant(pending.tenant_id, pending.principal_id);
  await assert.rejects(ops.get(pending.operation_id), /operation_room_503/);
  await assert.rejects(ops.transition(pending.operation_id, { status: "completed" }), /operation_room_503/);
  roomDown = false;
  assert.equal(await ops.get(pending.operation_id), null, "post-cutover D1 rows are outside the fallback");
  assert.equal(await ops.transition(pending.operation_id, { status: "completed" }), null);
  assert.equal((await base.getMcpOperation(pending.operation_id))?.status, "pending");
  const transfer = { ...makeOp("op_transfer_post_cutover"), tool: "__transfer_preflight_source" };
  await base.putMcpOperation(transfer);
  assert.equal((await ops.get(transfer.operation_id))?.status, "pending");
  assert.equal((await ops.transition(transfer.operation_id, { status: "failed" }))?.status, "failed");
  base.getOperationStoreCutover = async () => { throw new Error("cutover unavailable"); };
  await assert.rejects(resolver.forTenant(pending.tenant_id, pending.principal_id), /operation_store_cutover_unavailable/);
});

function fakeDoState() {
  let alarm: number | null = null;
  const rows = new Map<string, unknown>();
  return {
    rows,
    storage: {
      get: async (key: string) => rows.get(key),
      put: async (key: string, value: unknown) => {
        rows.set(key, value);
      },
      delete: async (key: string) => rows.delete(key),
      getAlarm: async () => alarm,
      setAlarm: async (next: number) => { alarm = next; },
      list: async (opts: { prefix: string; limit?: number; startAfter?: string }) => {
        const out = new Map<string, unknown>();
        for (const key of [...rows.keys()].sort()) {
          if (key.startsWith(opts.prefix) && (opts.startAfter === undefined || key > opts.startAfter)) {
            out.set(key, rows.get(key));
            if (out.size >= (opts.limit ?? 128)) break;
          }
        }
        return out;
      },
    },
    blockConcurrencyWhile: async (fn: () => Promise<void>) => {
      await fn();
    },
  };
}

async function opRoomCall(
  room: OperationRoom,
  tenantId: string,
  action: string,
  body: Record<string, unknown>,
  secret = OP_SECRET,
  claimsTenant = tenantId,
): Promise<{ status: number; json: Record<string, unknown> }> {
  const raw = JSON.stringify({ action, ...body });
  const { sha256Hex } = await import("./util.ts");
  const headers = await internalDoHeaders(secret, {
    op: "op_store",
    device_id: "",
    principal_id: "prin_ops",
    tenant_id: claimsTenant,
    correlation_id: "",
    method: "POST",
    path: "/op-store",
    body_sha256: await sha256Hex(raw),
  });
  const res = await room.fetch(
    new Request(`https://operation-room/op-store?tenant_id=${encodeURIComponent(tenantId)}`, {
      method: "POST",
      headers,
      body: raw,
    }),
  );
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

test("OperationRoom rearms retention when the page is young or the storage read fails", async () => {
  const state = fakeDoState();
  const env = { SESSION_SECRET: OP_SECRET };
  const room = new OperationRoom(state as unknown as DurableObjectState, env);
  const committed = await opRoomCall(room, "ten_ops", "put", { op: makeOp("op_young") });
  assert.equal(committed.status, 200);
  assert.ok(await state.storage.getAlarm());
  const wake = new OperationRoom(state as unknown as DurableObjectState, env);
  let scheduled = 0;
  const setAlarm = state.storage.setAlarm;
  state.storage.setAlarm = async (next) => { scheduled += 1; await setAlarm(next); };
  await wake.alarm();
  assert.equal(scheduled, 1);
  state.storage.list = async () => { throw new Error("transient read failure"); };
  await wake.alarm();
  assert.equal(scheduled, 2);
});

test("OperationRoom endpoint round-trips claims with tenant-bound auth", async () => {
  const state = fakeDoState();
  const room = new OperationRoom(
    state as unknown as DurableObjectState,
    { SESSION_SECRET: OP_SECRET, MCP_OPS_MAX_PER_TENANT: "100" },
  );
  const claimed = await opRoomCall(room, "ten_ops", "claim", { op: makeOp("op_ep_1") });
  assert.equal(claimed.status, 200);
  assert.equal(claimed.json.outcome, "created");
  const again = await opRoomCall(room, "ten_ops", "claim", { op: makeOp("op_ep_1") });
  assert.equal(again.json.outcome, "existing");
  const got = await opRoomCall(room, "ten_ops", "get", { operation_id: "op_ep_1" });
  assert.equal((got.json.op as { status: string }).status, "pending");
  const terminal = await opRoomCall(room, "ten_ops", "transition", {
    operation_id: "op_ep_1",
    transition: { status: "completed", summary: "done" },
    from_statuses: ["pending"],
  });
  assert.equal((terminal.json.op as { status: string }).status, "completed");
  const byIdem = await opRoomCall(room, "ten_ops", "get_by_idempotency", {
    principal_id: "prin_ops",
    device_id: "dev_ops",
    idempotency_key: "idem_op_ep_1",
  });
  assert.equal((byIdem.json.op as { operation_id: string }).operation_id, "op_ep_1");

  // Wrong secret, foreign tenant, and malformed records fail closed.
  const badSecret = await opRoomCall(room, "ten_ops", "get", { operation_id: "op_ep_1" }, "wrong-secret");
  assert.equal(badSecret.status, 401);
  const foreign = await opRoomCall(room, "ten_other", "get", { operation_id: "op_ep_1" }, OP_SECRET, "ten_ops");
  assert.equal(foreign.status, 403);
  const invalid = await opRoomCall(room, "ten_ops", "claim", { op: { operation_id: "" } });
  assert.equal(invalid.status, 400);

  // TTL prune runs on alarm without throwing.
  await room.alarm();
  assert.equal(((await opRoomCall(room, "ten_ops", "get", { operation_id: "op_ep_1" })).json.op as {
    status: string;
  }).status, "completed");
});

test("OperationRoomStore client surfaces room errors without inventing state", async () => {  const calls: Array<{ tenant: string; action: string }> = [];
  const env = {
    SESSION_SECRET: OP_SECRET,
    OPERATION_ROOM: {
      idFromName: (name: string) => ({ name }),
      get: (_id: unknown) => ({
        fetch: async (request: Request) => {
          const body = (await request.json()) as { action: string };
          const url = new URL(request.url);
          calls.push({ tenant: url.searchParams.get("tenant_id") || "", action: body.action });
          if (body.action === "get") return new Response(JSON.stringify({ op: null }));
          return new Response(JSON.stringify({ error: "boom" }), { status: 500 });
        },
      }),
    },
  };
  const client = new OperationRoomStore(env, "ten_ops", "prin_ops");
  assert.equal(await client.get("op_missing"), null);
  await assert.rejects(client.claim(makeOp("op_x")), /operation_room_500/);
  assert.deepEqual(calls[0], { tenant: "ten_ops", action: "get" });
});

test("Hybrid over a real OperationRoom covers claim, poll, and terminal flows", async () => {
  const state = fakeDoState();
  const room = new OperationRoom(
    state as unknown as DurableObjectState,
    { SESSION_SECRET: OP_SECRET, MCP_OPS_MAX_PER_TENANT: "100" },
  );
  // In-process DO wiring: the namespace stub calls room.fetch directly, so
  // auth, validation, and storage all run for real.
  const namespace = {
    idFromName: (name: string) => ({ name }),
    get: (_id: unknown) => ({
      fetch: (request: Request) => room.fetch(request),
    }),
  };
  const base = new MemoryStore();
  await base.ensureBootstrap();
  const d1 = new D1OperationStore(base);
  const hybrid = new HybridOperationStore(
    new OperationRoomStore(
      { OPERATION_ROOM: namespace, SESSION_SECRET: OP_SECRET },
      "ten_ops",
      "prin_ops",
    ),
    d1,
    "ten_ops",
    Date.now() + 60_000,
  );

  // Claim a new key: D1 has no owner, the room creates it.
  const created = await hybrid.claim(makeOp("op_e2e_1"));
  assert.equal(created.outcome, "created");
  assert.equal(created.op.operation_id, "op_e2e_1");

  // Poll by id and by correlation through the hybrid.
  assert.equal((await hybrid.get("op_e2e_1"))?.status, "pending");
  assert.equal((await hybrid.getByCorrelation("op_e2e_1"))?.operation_id, "op_e2e_1");

  // Terminalize through the hybrid (room primary).
  const terminal = await hybrid.transition("op_e2e_1", { status: "completed", summary: "done" }, ["pending"]);
  assert.equal(terminal?.status, "completed");
  assert.equal(terminal?.summary, "done");

  // Wide update falls back correctly and stays visible.
  const wide = await hybrid.update("op_e2e_1", { summary: "wide-write" }, ["completed"]);
  assert.equal(wide?.summary, "wide-write");

  // A pre-cutover D1 row stays readable and terminalizable through the same handle.
  await base.putMcpOperation(makeOp("op_legacy_e2e"));
  assert.equal((await hybrid.get("op_legacy_e2e"))?.status, "pending");
  const legacyTerminal = await hybrid.transition("op_legacy_e2e", { status: "failed", summary: "late result" }, ["pending"]);
  assert.equal(legacyTerminal?.status, "failed");

  // Duplicate put across authorities is refused instead of shadowing.
  await assert.rejects(hybrid.put(makeOp("op_legacy_e2e")), /mcp_operation_exists/);
});
