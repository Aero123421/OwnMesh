/**
 * #339 / #338 / #359 / #328 Control Plane hardening:
 * JSON body shape errors are 400s, schema readiness takes two D1 round trips,
 * batch-approval commitments read once, the isolate operation cache is
 * bounded, and cancel authorizes the device before fencing the target.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { openSqlite } from "./__tests__/room-harness.ts";
import worker, { __setTestStore } from "./index.ts";
import { handleMcp } from "./mcp.ts";
import { OPERATION_TRACKER_MAX_ENTRIES, OperationTracker } from "./mcp-op-tracker.ts";
import { approvalCommitmentForIds, approvalSetCommitment } from "./owner-auth.ts";
import { SCHEMA_READINESS_OBJECTS } from "./schema-readiness.ts";
import { MemoryStore, SqlStore, type ControlPlaneStore, type McpOperationRecord, type SqlDatabase } from "./store.ts";
import { JsonShapeError, readRequestJsonLimited } from "./util.ts";

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

function jsonRequest(path: string, body: string, headers: Record<string, string> = {}): Request {
  return new Request(`https://cp.test${path}`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body });
}

test("#339: JSON null, arrays, and scalars are shape errors, never TypeErrors", async () => {
  for (const body of ["null", "[]", "[1,2]", "42", "\"text\"", "true"]) {
    await assert.rejects(readRequestJsonLimited(jsonRequest("/x", body)), JsonShapeError, body);
  }
  assert.deepEqual(await readRequestJsonLimited(jsonRequest("/x", "")), {});
  assert.deepEqual(await readRequestJsonLimited(jsonRequest("/x", "{\"a\":1}")), { a: 1 });
});

test("#339: endpoints answer non-object JSON with 400-class errors instead of 500", async () => {
  const store = new MemoryStore();
  __setTestStore(store);
  try {
    const env = { SESSION_SECRET: "hardening-session-secret-0123456789", OWNMESH_DEV_AUTH_BYPASS: "false" };
    const mcp = await worker.fetch(jsonRequest("/mcp", "null"), env, ctx);
    assert.equal(mcp.status, 400);
    assert.equal(((await mcp.json()) as { error: { code: number } }).error.code, -32600);
    for (const path of ["/oauth/token", "/oauth/register", "/oauth/revoke"]) {
      const response = await worker.fetch(jsonRequest(path, "null"), env, ctx);
      assert.ok(response.status >= 400 && response.status < 500, `${path} → ${response.status}`);
    }
  } finally {
    __setTestStore(null);
  }
});

/** Count D1 round trips: each first/all/run outside a batch, and each batch, is one RTT. */
function countingAdapter(base: SqlDatabase): { db: SqlDatabase; rtt: () => number } {
  let rtt = 0;
  let inBatch = false;
  const db: SqlDatabase = {
    prepare(query) {
      const statement = base.prepare(query);
      const wrap = <T>(fn: () => Promise<T>) => {
        if (!inBatch) rtt += 1;
        return fn();
      };
      const api = {
        bind(...values: unknown[]) {
          statement.bind(...values);
          return api;
        },
        first: <T>(col?: string) => wrap(() => statement.first<T>(col)),
        run: <T>() => wrap(() => statement.run<T>()),
        all: <T>() => wrap(() => statement.all<T>()),
      };
      return api as unknown as ReturnType<SqlDatabase["prepare"]>;
    },
    async batch<T>(statements: Parameters<NonNullable<SqlDatabase["batch"]>>[0]): Promise<T[]> {
      rtt += 1;
      inBatch = true;
      try {
        return await base.batch!<T>(statements);
      } finally {
        inBatch = false;
      }
    },
  };
  return { db, rtt: () => rtt };
}

test("#338/#359: schema readiness takes two D1 round trips and stays exact per check", async () => {
  const { adapter, db: raw } = openSqlite();
  const counted = countingAdapter(adapter);
  const store = new SqlStore(counted.db, "sqlite");
  const ready = await store.schemaReadiness();
  assert.equal(ready.schema_ready, true, JSON.stringify(ready.checks));
  assert.equal(counted.rtt(), 2, "sqlite_master + one projection batch");
  assert.ok(Object.keys(SCHEMA_READINESS_OBJECTS).length >= 30);

  // Drop one column-bearing table and one index: only those checks go false.
  raw.exec("DROP INDEX idx_notification_targets_principal");
  raw.exec("ALTER TABLE mcp_session_taint RENAME COLUMN reason TO why");
  const degraded = await new SqlStore(adapter, "sqlite").schemaReadiness();
  assert.equal(degraded.schema_ready, false);
  const failing = Object.entries(degraded.checks).filter(([, ok]) => !ok).map(([key]) => key).sort();
  assert.deepEqual(failing, ["mcp_session_taint", "notification_targets"]);
});

function op(id: string, overrides: Partial<McpOperationRecord> = {}): McpOperationRecord {
  const now = new Date().toISOString();
  return {
    operation_id: id, tenant_id: "ten_default", principal_id: "prin_dev", device_id: "dev_batch_01", tool: "ownmesh_fs_write",
    status: "approval_required", summary: "ask", data: {}, truncated: false, next_cursor: null, approval_required: true, warnings: [],
    correlation_id: id, payload_hash: id.slice(-1).repeat(64).replace(/[^0-9a-f]/g, "a"), policy_authority: "ownmesh_device",
    created_at: now, updated_at: now, ...overrides,
  };
}

test("#338: batch-approval commitments read every operation in one query", async () => {
  const { adapter } = openSqlite();
  const counted = countingAdapter(adapter);
  const store = new SqlStore(counted.db, "sqlite");
  await store.ensureBootstrap();
  for (const id of ["op_b1", "op_b2", "op_b3"]) await store.putMcpOperation(op(id));
  const before = counted.rtt();
  const approver = { id: "prin_dev", tenant_id: "ten_default" };
  const commitment = await approvalCommitmentForIds(store, approver, ["op_b3", "op_b1", "op_b2"]);
  assert.equal(counted.rtt() - before, 1);
  const ordered = ["op_b3", "op_b1", "op_b2"].map((id) => ({ operation_id: id, payload_hash: op(id).payload_hash! }));
  assert.equal(commitment, await approvalSetCommitment(ordered));
  // The commitment is over the set, so the batched read cannot reorder it.
  assert.equal(commitment, await approvalCommitmentForIds(store, approver, ["op_b1", "op_b2", "op_b3"]));
  assert.equal(await approvalCommitmentForIds(store, approver, ["op_b1", "op_missing"]), null);
  assert.equal(await approvalCommitmentForIds(store, { id: "prin_other", tenant_id: "ten_default" }, ["op_b1"]), null);
});

test("#338: the isolate operation cache is a bounded LRU of data-free summaries", () => {
  const tracker = new OperationTracker<{ operation_id: string; data?: Record<string, unknown>; status?: string }>();
  for (let i = 0; i < OPERATION_TRACKER_MAX_ENTRIES + 50; i += 1) {
    tracker.put({ operation_id: `op_${i}`, data: { blob: "x".repeat(1024) }, status: "pending" });
    if (i === OPERATION_TRACKER_MAX_ENTRIES - 1) tracker.get("op_0");
  }
  assert.equal(tracker.size, OPERATION_TRACKER_MAX_ENTRIES);
  assert.ok(tracker.get("op_0"), "recently read entries survive eviction");
  assert.equal(tracker.get("op_1"), undefined, "the least recently used entry is evicted");
  assert.deepEqual(tracker.get(`op_${OPERATION_TRACKER_MAX_ENTRIES + 49}`)?.data, {});
  assert.equal(tracker.update("op_0", { status: "completed" })?.status, "completed");
});

test("#328: cancel authorizes the device before fencing the target as cancel_requested", async () => {
  const store: ControlPlaneStore = new MemoryStore();
  await store.ensureBootstrap();
  const token = (await store.issueTokens("client_mcp", "prin_dev", "ownmesh.read ownmesh.exec")).access_token;
  await store.putDevice({
    id: "dev_revoked_01", tenant_id: "ten_default", principal_id: "prin_dev", name: "old", hostname: "old", os: "t", arch: "t",
    agent_version: "t", protocol_version: "ownmesh.device/1.0", public_key: "ab".repeat(32), revoked: true,
    created_at: new Date().toISOString(), status: "revoked",
  });
  await store.putMcpOperation(op("op_cancel_target", { device_id: "dev_revoked_01", tool: "ownmesh_command_run", status: "pending", approval_required: false }));
  let routed = 0;
  const response = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "ownmesh_cancel_operation", arguments: { operation_id: "op_cancel_target", idempotency_key: "c1" } } }),
    }),
    store,
    new URL("https://cp.test/mcp"),
    { routeToDevice: async () => { routed += 1; return { status: "routed_to_device" }; } },
  );
  const body = (await response.json()) as { error?: { code: number } };
  assert.equal(body.error?.code, -32004);
  assert.equal(routed, 0);
  assert.equal((await store.getMcpOperation("op_cancel_target"))?.status, "pending", "no destructive fence before authorization");
});
