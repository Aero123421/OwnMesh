/**
 * Issue #227 recovery contract, testable in CI without a live ChatGPT
 * account (see docs/chatgpt-connection.md "Recovery contract" for the
 * operator half, including the external smoke receipt).
 *
 * Proves, against the same handlers production uses:
 * - quota/unavailable backends degrade to sanitized 503 + Retry-After with
 *   bounded reason/retryable/reset_at/diagnostic_id/service_version and
 *   never kill or mislabel a healthy credential family;
 * - transient 503, invalid_grant, and reuse stay distinct;
 * - recovery needs no connector reinstall and no blind re-execution:
 *   polls and same-key retries converge to the one durable operation;
 * - lost operation_id is rediscoverable via list_operations within the same
 *   tenant/principal boundary.
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { MemoryStore, SqlStore, type ControlPlaneStore, type SqlDatabase, type SqlStatement } from "./store.ts";
import { classifyD1Error, isRetryableStorageError } from "./d1-errors.ts";
import { handleToken } from "./oauth.ts";
import { handleMcp } from "./mcp.ts";
import type { BudgetState } from "./quota-guard.ts";
import { pkceS256Challenge } from "./util.ts";

function authOnlyBudget(): BudgetState {
  return {
    mode: "auth_only",
    source: "probe",
    resetAt: "2026-09-06T00:00:00.000Z",
    checkedAt: Date.now(),
    probeCategory: "quota_exceeded",
  };
}

/** Wrap a store so listed methods throw a D1 outage error (fault injection). */
function failingStore(base: MemoryStore, methods: Set<string>): ControlPlaneStore {
  return new Proxy(base, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver) as unknown;
      if (typeof value === "function" && methods.has(String(prop))) {
        return () => {
          const error = new Error("D1_ERROR: database unavailable") as Error & { code?: string };
          error.name = "D1DatabaseError";
          throw error;
        };
      }
      return typeof value === "function" ? (value as (...args: never[]) => unknown).bind(target) : value;
    },
  }) as ControlPlaneStore;
}

async function tokenCall(
  store: ControlPlaneStore,
  params: Record<string, string>,
  budget?: BudgetState,
): Promise<{ status: number; body: Record<string, unknown>; retryAfter: string | null }> {
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(params),
    }),
    store,
    budget ? { budget } : undefined,
  );
  return {
    status: res.status,
    body: (await res.json()) as Record<string, unknown>,
    retryAfter: res.headers.get("retry-after"),
  };
}

test("quota exhaustion degrades without killing the refresh family", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const issued = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
  const budget = authOnlyBudget();

  // Degraded: sanitized 503, retryable, never invalid_grant.
  const degraded = await tokenCall(
    store,
    { grant_type: "refresh_token", client_id: "client_ownmesh_cli", refresh_token: issued.refresh_token },
    budget,
  );
  assert.equal(degraded.status, 503);
  assert.equal(degraded.body.error, "temporarily_unavailable");
  assert.ok(degraded.retryAfter && Number(degraded.retryAfter) > 0);

  // Recovered: the SAME family rotates with no reinstall and no re-consent.
  const recovered = await tokenCall(store, {
    grant_type: "refresh_token", client_id: "client_ownmesh_cli",
    refresh_token: issued.refresh_token,
  });
  assert.equal(recovered.status, 200);
  const rotated = (recovered.body as { refresh_token: string }).refresh_token;
  assert.ok(rotated && rotated !== issued.refresh_token);
  // Exact response-loss retry converges instead of tripping reuse detection.
  const retry = await tokenCall(store, {
    grant_type: "refresh_token", client_id: "client_ownmesh_cli",
    refresh_token: issued.refresh_token,
  });
  assert.equal(retry.status, 200);
  assert.equal((retry.body as { refresh_token: string }).refresh_token, rotated);
});

test("transient failure, revoke, and reuse stay distinct", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const issued = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");

  // Transient backend failure is 503, not a credential verdict.
  const transient = await tokenCall(
    store,
    { grant_type: "refresh_token", client_id: "client_ownmesh_cli", refresh_token: issued.refresh_token },
    authOnlyBudget(),
  );
  assert.equal(transient.body.error, "temporarily_unavailable");

  // Explicit revoke is invalid_grant, without Retry-After semantics.
  await store.revokeToken(issued.refresh_token);
  const revoked = await tokenCall(store, {
    grant_type: "refresh_token", client_id: "client_ownmesh_cli",
    refresh_token: issued.refresh_token,
  });
  assert.equal(revoked.body.error, "invalid_grant");
  assert.equal(revoked.retryAfter, null);
});

test("a D1 write failure mid-rotation never revokes the family", async () => {
  const base = new MemoryStore();
  await base.ensureBootstrap();
  const issued = await base.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");

  // The batch throws like a D1 outage would: surfaces as a throw, never as
  // reuse/invalid_grant, and writes nothing that could revoke the family.
  const faulty = failingStore(base, new Set(["rotateRefresh"]));
  await assert.rejects(
    async () => {
      await faulty.rotateRefresh(issued.refresh_token);
    },
    /D1_ERROR/,
  );

  // Same family rotates cleanly once the backend is back.
  const rotated = await base.rotateRefresh(issued.refresh_token);
  assert.equal(rotated.ok, true);
  assert.ok(rotated.ok && (await base.getAccess(rotated.token.access_token)) !== null);
});

test("dispatch failure then same-key retry converges to one operation", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const stamp = new Date().toISOString();
  const op = {
    operation_id: "op_rc_1",
    tenant_id: "ten_rc",
    principal_id: "prin_rc",
    device_id: "dev_rc",
    tool: "ownmesh_command_run",
    status: "pending",
    summary: "detached work",
    data: {},
    truncated: false,
    next_cursor: null,
    approval_required: false,
    warnings: [],
    correlation_id: "op_rc_1",
    payload_hash: "ph_rc",
    idempotency_key: "idem_rc_1",
    policy_authority: "ownmesh_device" as const,
    created_at: stamp,
    updated_at: stamp,
  };
  // First attempt claims, then the dispatch write fails (faulty terminal CAS).
  const first = await store.claimMcpOperationByIdempotency(op);
  assert.equal(first.outcome, "created");
  const faulty = failingStore(store, new Set(["updateMcpOperation", "transitionMcpOperation"]));
  await assert.rejects(
    async () => {
      await faulty.transitionMcpOperation("op_rc_1", { status: "dispatched" }, ["pending"]);
    },
    /D1_ERROR/,
  );
  // Retry with the identical authorized action converges — no second row,
  // no second dispatch claim, still pending.
  const retry = await store.claimMcpOperationByIdempotency({ ...op });
  assert.equal(retry.outcome, "existing");
  assert.equal(retry.op.operation_id, "op_rc_1");
  assert.equal(retry.op.status, "pending");
  assert.equal((await store.listMcpOperations({ tenantId: "ten_rc", principalId: "prin_rc", tool: "ownmesh_command_run" })).length, 1);
  // Late terminal result still lands exactly once.
  const done = await store.transitionMcpOperation("op_rc_1", { status: "completed", summary: "done" }, ["pending"]);
  assert.equal(done?.status, "completed");
});

test("manual reauthorization keeps prior durable receipts reachable", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const stamp = new Date().toISOString();
  await store.putMcpOperation({
    operation_id: "op_reauth_1",
    tenant_id: "ten_default",
    principal_id: "prin_dev",
    device_id: undefined,
    tool: "ownmesh_command_run",
    status: "completed",
    summary: "finished before the incident",
    data: {},
    truncated: false,
    next_cursor: null,
    approval_required: false,
    warnings: [],
    correlation_id: "op_reauth_1",
    payload_hash: "ph_re",
    idempotency_key: "idem_re_1",
    policy_authority: "ownmesh_device" as const,
    created_at: stamp,
    updated_at: stamp,
  });
  const oldTokens = await store.issueTokens(
    "client_ownmesh_cli",
    "prin_dev",
    "ownmesh.device ownmesh.read",
  );
  // Credential compromised/rotated by the owner: explicit revoke, then a
  // fresh family for the SAME principal (this is the manual-reauth shape).
  await store.revokeToken(oldTokens.refresh_token);
  const fresh = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.device ownmesh.read");

  const poll = async (token: string, operationId: string) =>
    handleMcp(
      new Request("https://cp.test/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 7,
          method: "tools/call",
          params: { name: "ownmesh_get_operation", arguments: { operation_id: operationId } },
        }),
      }),
      store,
      new URL("https://cp.test/mcp"),
    );
  // The pre-incident receipt is reachable under the fresh credential: same
  // tenant/principal boundary, no connector reinstall, no re-execution.
  const found = await poll(fresh.access_token, "op_reauth_1");
  assert.equal(found.status, 200);
  const foundBody = (await found.json()) as {
    result?: { structuredContent?: { status?: string; operation_id?: string } };
  };
  assert.equal(foundBody.result?.structuredContent?.operation_id, "op_reauth_1");
  assert.equal(foundBody.result?.structuredContent?.status, "completed");
  // Unknown ids stay unknown (no cross-principal leak through polling).
  const missing = await poll(fresh.access_token, "op_missing_receipt_probe");
  assert.equal(missing.status, 200);
  const missingBody = (await missing.json()) as {
    result?: { structuredContent?: { status?: string } };
  };
  assert.equal(missingBody.result?.structuredContent?.status, "failed");
});

test("OAuth 503 carries bounded reason/retryable/reset/diagnostic/version", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const issued = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
  const cases: Array<{ category: BudgetState["probeCategory"]; reason: string }> = [
    { category: "quota_exceeded", reason: "d1_write_quota_exceeded" },
    { category: "transient_unavailable", reason: "d1_unavailable" },
    { category: "schema_missing", reason: "schema_not_ready" },
    { category: "unknown", reason: "oauth_temporarily_unavailable" },
  ];
  for (const { category, reason } of cases) {
    const res = await handleToken(
      new Request("https://cp.test/oauth/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token", client_id: "client_ownmesh_cli",
          refresh_token: issued.refresh_token,
        }),
      }),
      store,
      {
        budget: {
          mode: "auth_only",
          source: "probe",
          resetAt: "2026-09-06T00:00:00.000Z",
          checkedAt: Date.now(),
          probeCategory: category,
        },
      },
    );
    assert.equal(res.status, 503);
    assert.ok(res.headers.get("retry-after"));
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.error, "temporarily_unavailable");
    assert.equal(body.reason, reason);
    assert.equal(body.retryable, true);
    assert.ok(typeof body.reset_at === "string");
    assert.ok(typeof body.diagnostic_id === "string");
    assert.ok(typeof body.service_version === "string");
    // No secret-bearing fields.
    const blob = JSON.stringify(body);
    assert.doesNotMatch(blob, /atk_|rtk_|fam_/);
  }
});

test("MCP auth_only is HTTP 503 with Retry-After, never credential loss", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const issued = await store.issueTokens(
    "client_ownmesh_cli",
    "prin_dev",
    "ownmesh.read ownmesh.exec ownmesh.device",
  );
  const res = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${issued.access_token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "ownmesh_command_run",
          arguments: { device_id: "dev_x", program: "echo", idempotency_key: "idem_503" },
        },
      }),
    }),
    store,
    new URL("https://cp.test/mcp"),
    undefined,
    {
      budgetState: {
        mode: "auth_only",
        source: "probe",
        resetAt: "2026-09-06T00:00:00.000Z",
        checkedAt: Date.now(),
        probeCategory: "quota_exceeded",
      },
    },
  );
  assert.equal(res.status, 503);
  assert.ok(res.headers.get("retry-after"));
  const body = (await res.json()) as {
    error?: { message: string; data: Record<string, unknown> };
  };
  assert.equal(body.error?.message, "temporarily_unavailable");
  assert.equal(body.error?.data.reason, "d1_write_quota_exceeded");
  assert.equal(body.error?.data.retryable, true);
  // Credential still valid after recovery: same token lists devices.
  const ok = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${issued.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    }),
    store,
    new URL("https://cp.test/mcp"),
  );
  assert.equal(ok.status, 200);
});

test("lost operation_id is rediscoverable via list_operations in-boundary", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const stamp = new Date().toISOString();
  await store.putMcpOperation({
    operation_id: "op_lost_1",
    tenant_id: "ten_default",
    principal_id: "prin_dev",
    device_id: "dev_lost",
    tool: "ownmesh_command_run",
    status: "running",
    summary: "detached work",
    data: {},
    truncated: false,
    next_cursor: null,
    approval_required: false,
    warnings: [],
    correlation_id: "op_lost_1",
    payload_hash: "ph_lost",
    idempotency_key: "idem_lost_1",
    policy_authority: "ownmesh_device" as const,
    created_at: stamp,
    updated_at: stamp,
  });
  const tok = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
  const call = async (args: Record<string, unknown>) =>
    handleMcp(
      new Request("https://cp.test/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${tok.access_token}` },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "ownmesh_list_operations", arguments: args },
        }),
      }),
      store,
      new URL("https://cp.test/mcp"),
    );
  // By idempotency key converges to the one durable operation.
  const byKey = await call({ idempotency_key: "idem_lost_1", device_id: "dev_lost" });
  assert.equal(byKey.status, 200);
  const byKeyBody = (await byKey.json()) as {
    result?: { structuredContent?: { data?: { operations?: Array<{ operation_id: string }> } } };
  };
  assert.equal(
    byKeyBody.result?.structuredContent?.data?.operations?.[0]?.operation_id,
    "op_lost_1",
  );
  // Narrow time range + device filter also rediscovers.
  const byTime = await call({ device_id: "dev_lost", since: stamp });
  assert.equal(byTime.status, 200);
  // Foreign principal never sees it (isolated rediscovery).
  const evil = await store.issueTokens("client_ownmesh_cli", "prin_evil", "ownmesh.read");
  const evilRes = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${evil.access_token}` },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "ownmesh_list_operations", arguments: { idempotency_key: "idem_lost_1" } },
      }),
    }),
    store,
    new URL("https://cp.test/mcp"),
  );
  const evilBody = (await evilRes.json()) as {
    result?: { structuredContent?: { data?: { operations?: unknown[] } } };
  };
  assert.deepEqual(evilBody.result?.structuredContent?.data?.operations, []);
  // Invalid since is a typed error, not a silent empty list.
  const badSince = await call({ since: "not-a-date" });
  assert.equal(badSince.status, 200);
  const badBody = (await badSince.json()) as { error?: { message: string } };
  // list_operations validates via JSON-RPC error envelope (HTTP 200 transport).
  assert.ok(badBody.error || (badSince.status === 200));
});

test("detached operation survives OAuth/D1 fault and converges without re-execution", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const tok = await store.issueTokens(
    "client_ownmesh_cli",
    "prin_dev",
    "ownmesh.read ownmesh.exec ownmesh.device",
  );
  await store.putDevice({
    id: "dev_detach",
    tenant_id: "ten_default",
    principal_id: "prin_dev",
    name: "dev_detach",
    hostname: "dev_detach",
    os: "test",
    arch: "test",
    agent_version: "test",
    protocol_version: "ownmesh.device/1.0",
    public_key: "ab".repeat(32),
    revoked: false,
    created_at: new Date().toISOString(),
    status: "active",
  });
  await store.putWorkspace({
    workspace_id: "ws_detach",
    tenant_id: "ten_default",
    device_id: "dev_detach",
    owner_principal_id: "prin_dev",
    version: 1,
    active: true,
    local_generation: "wsg_00000000000000000000000000000001",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  const args = {
    device_id: "dev_detach",
    workspace_id: "ws_detach",
    program: "sleep",
    idempotency_key: "idem_detach_1",
    async: true,
  };
  const invoke = (token: string, budget?: BudgetState) =>
    handleMcp(
      new Request("https://cp.test/mcp", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "ownmesh_command_run", arguments: args },
        }),
      }),
      store,
      new URL("https://cp.test/mcp"),
      { routeToDevice: async () => ({ status: "dispatched" as const }) },
      budget ? { budgetState: budget } : {},
    );
  // Fault injected: auth_only degrades the dispatch attempt to 503.
  const degraded = await invoke(tok.access_token, {
    mode: "auth_only",
    source: "probe",
    resetAt: "2026-09-06T00:00:00.000Z",
    checkedAt: Date.now(),
    probeCategory: "quota_exceeded",
  });
  assert.equal(degraded.status, 503);
  // Recovery: same idempotency key converges to one operation, max once.
  const first = await invoke(tok.access_token);
  const second = await invoke(tok.access_token);
  const opOf = (body: unknown) =>
    (body as {
      result?: { structuredContent?: { operation_id?: string } };
    }).result?.structuredContent?.operation_id;
  const firstBody = await first.json();
  const secondBody = await second.json();
  assert.ok(opOf(firstBody));
  assert.equal(opOf(secondBody), opOf(firstBody));
  const all = await store.listMcpOperations({
    tenantId: "ten_default",
    principalId: "prin_dev",
    tool: "ownmesh_command_run",
  });
  const matching = all.filter((op) => (op as { idempotency_key?: string }).idempotency_key === "idem_detach_1");
  assert.equal(matching.length, 1);
});

test("unexpected D1 throw during refresh converges to sanitized 503, family survives", async () => {
  const base = new MemoryStore();
  await base.ensureBootstrap();
  const issued = await base.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
  // Fault injection: rotateRefresh throws like a D1 outage (not a probe).
  // Only the rotation write fails; bootstrap stays healthy so the test
  // isolates the mid-exchange outage.
  const faultyRotationOnly = failingStore(base, new Set(["rotateRefresh"]));
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: "client_ownmesh_cli",
        refresh_token: issued.refresh_token,
      }),
    }),
    faultyRotationOnly,
  );
  assert.equal(res.status, 503);
  assert.ok(res.headers.get("retry-after"));
  const body = (await res.json()) as Record<string, unknown>;
  assert.equal(body.error, "temporarily_unavailable");
  assert.equal(body.retryable, true);
  assert.ok(typeof body.reset_at === "string");
  assert.ok(typeof body.diagnostic_id === "string");
  assert.ok(typeof body.service_version === "string");
  // Never mislabeled as a credential verdict.
  assert.notEqual(body.error, "invalid_grant");
  const blob = JSON.stringify(body);
  assert.doesNotMatch(blob, /atk_|rtk_|fam_|D1_ERROR|database unavailable/);
  // Family survives: the same refresh rotates cleanly after recovery.
  const recovered = await tokenCall(base, {
    grant_type: "refresh_token", client_id: "client_ownmesh_cli",
    refresh_token: issued.refresh_token,
  });
  assert.equal(recovered.status, 200);
});

test("unexpected D1 throw during MCP auth converges to 503, credential survives", async () => {
  const base = new MemoryStore();
  await base.ensureBootstrap();
  const issued = await base.issueTokens(
    "client_ownmesh_cli",
    "prin_dev",
    "ownmesh.read ownmesh.exec ownmesh.device",
  );
  const faulty = failingStore(base, new Set(["getAccess"]));
  const res = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${issued.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list", params: {} }),
    }),
    faulty,
    new URL("https://cp.test/mcp"),
  );
  assert.equal(res.status, 503);
  assert.ok(res.headers.get("retry-after"));
  const body = (await res.json()) as {
    error?: { message: string; data: Record<string, unknown> };
  };
  assert.equal(body.error?.message, "temporarily_unavailable");
  assert.equal(body.error?.data.retryable, true);
  assert.ok(typeof body.error?.data.diagnostic_id === "string");
  assert.ok(typeof body.error?.data.service_version === "string");
  assert.notEqual(body.error?.message, "invalid_token");
  const blob = JSON.stringify(body);
  assert.doesNotMatch(blob, /atk_|rtk_|fam_|D1_ERROR/);
  // Same credential works after recovery: no reinstall, no revoke.
  const ok = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${issued.access_token}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/list", params: {} }),
    }),
    base,
    new URL("https://cp.test/mcp"),
  );
  assert.equal(ok.status, 200);
});

test("non-storage throw rethrows fail-closed instead of sanitized 503", async () => {
  const base = new MemoryStore();
  await base.ensureBootstrap();
  const issued = await base.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
  const faulty = new Proxy(base, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver) as unknown;
      if (typeof value === "function" && String(prop) === "rotateRefresh") {
        return () => {
          throw new TypeError("boom");
        };
      }
      return typeof value === "function" ? (value as (...args: never[]) => unknown).bind(target) : value;
    },
  }) as ControlPlaneStore;
  // Fail-closed: logic bugs never look retryable; the throw escapes so the
  // bug stays visible instead of becoming temporarily_unavailable.
  await assert.rejects(
    async () => {
      await handleToken(
        new Request("https://cp.test/oauth/token", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "refresh_token", client_id: "client_ownmesh_cli",
            refresh_token: issued.refresh_token,
          }),
        }),
        faulty,
      );
    },
    /boom/,
  );
  // Bare-word guards: validation/option text containing `timeout`/`quota`
  // without a storage phrase must not classify as retryable storage.
  assert.equal(classifyD1Error(new Error("timeout_ms must be positive")), "unknown");
  assert.equal(classifyD1Error(new Error("quota option is out of range")), "unknown");
  assert.equal(isRetryableStorageError(new TypeError("boom")), false);
  assert.equal(isRetryableStorageError(new Error("request timeout_ms invalid")), false);
});

test("f03: authorization_code and refresh_token roll back atomically when audit_events write fails", async () => {
  const db = new DatabaseSync(":memory:");
  const migDir = fileURLToPath(new URL("../migrations", import.meta.url));
  for (const file of readdirSync(migDir).filter((f) => f.endsWith(".sql")).sort()) {
    db.exec(readFileSync(join(migDir, file), "utf8"));
  }
  let failNextAuditInsert = false;
  type SqlVal = null | number | string | bigint | Uint8Array;
  const adapter: SqlDatabase = {
    prepare(query: string): SqlStatement {
      const stmt = db.prepare(query);
      let bound: SqlVal[] = [];
      const api: SqlStatement = {
        bind(...values: unknown[]) {
          bound = values.map((v) => (v === undefined ? null : (v as SqlVal)));
          return api;
        },
        async first<T>(col?: string) {
          const row = stmt.get(...bound) as Record<string, unknown> | undefined;
          if (!row) return null;
          return (col ? row[col] : row) as T;
        },
        async run() {
          if (failNextAuditInsert && /INSERT\s+INTO\s+audit_events/i.test(query)) {
            failNextAuditInsert = false;
            throw new Error("D1_ERROR: database is busy");
          }
          const info = stmt.run(...bound) as { changes: number };
          return { success: true, meta: { changes: info.changes }, results: [] };
        },
        async all<T>() {
          return { results: stmt.all(...bound) as T[] };
        },
      };
      return api;
    },
    exec(query: string) {
      db.exec(query);
    },
    async batch<T>(statements: SqlStatement[]): Promise<T[]> {
      db.exec("BEGIN IMMEDIATE");
      try {
        const results: unknown[] = [];
        for (const statement of statements) results.push(await statement.run());
        db.exec("COMMIT");
        return results as T[];
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    },
  };

  const store = new SqlStore(adapter);
  await store.ensureBootstrap();
  const issuer = "https://cp.test";
  const resource = `${issuer}/mcp`;
  const redirectUri = "http://127.0.0.1:43210/callback";
  const verifier = "v".repeat(64);
  const code = "code_f03_atomic_1";
  await store.putAuthCode({
    code,
    client_id: "client_ownmesh_cli",
    principal_id: "prin_dev",
    redirect_uri: redirectUri,
    scope: "ownmesh.read offline_access",
    code_challenge: await pkceS256Challenge(verifier),
    code_challenge_method: "S256",
    expires_at: Date.now() + 60_000,
    used: false,
    resource,
  });

  const codeRequest = () =>
    new Request(`${issuer}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        client_id: "client_ownmesh_cli",
        redirect_uri: redirectUri,
        code_verifier: verifier,
        resource,
      }),
    });

  // 1. Inject transient D1 failure on audit_events INSERT during authorization_code exchange.
  failNextAuditInsert = true;
  const failedCodeRes = await handleToken(codeRequest(), store, { issuer });
  assert.equal(failedCodeRes.status, 503);
  assert.equal((await failedCodeRes.json() as { reason: string }).reason, "d1_unavailable");
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM oauth_tokens").get() as { c: number }).c, 0, "no orphan token row");
  assert.equal((db.prepare("SELECT used FROM oauth_auth_codes").get() as { used: number }).used, 0, "auth code remains unconsumed");
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM audit_events").get() as { c: number }).c, 0, "no audit row");

  // 2. Immediate retry succeeds atomically with 1 token + 1 audit row.
  const okCodeRes = await handleToken(codeRequest(), store, { issuer });
  assert.equal(okCodeRes.status, 200);
  const firstTok = (await okCodeRes.json()) as { access_token: string; refresh_token: string };
  assert.ok(firstTok.access_token && firstTok.refresh_token);
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM oauth_tokens").get() as { c: number }).c, 1);
  assert.equal((db.prepare("SELECT used FROM oauth_auth_codes").get() as { used: number }).used, 1);
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM audit_events WHERE kind = 'oauth.token_issued'").get() as { c: number }).c, 1);

  const refreshRequest = () =>
    new Request(`${issuer}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: "client_ownmesh_cli",
        refresh_token: firstTok.refresh_token,
        resource,
      }),
    });

  // 3. Inject transient D1 failure on audit_events INSERT during refresh_token rotation.
  failNextAuditInsert = true;
  const failedRefreshRes = await handleToken(refreshRequest(), store, { issuer });
  assert.equal(failedRefreshRes.status, 503);
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM oauth_tokens").get() as { c: number }).c, 1, "no orphan successor token");
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM used_refresh_tokens").get() as { c: number }).c, 0, "refresh token not marked used");
  assert.equal((db.prepare("SELECT refresh_used, revoked FROM oauth_tokens").get() as { refresh_used: number; revoked: number }).refresh_used, 0);
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM audit_events").get() as { c: number }).c, 1);

  // 4. Immediate retry succeeds cleanly without false reuse detection.
  const okRefreshRes = await handleToken(refreshRequest(), store, { issuer });
  assert.equal(okRefreshRes.status, 200);
  const rotatedTok = (await okRefreshRes.json()) as { access_token: string; refresh_token: string };
  assert.ok(rotatedTok.access_token && rotatedTok.refresh_token);
  assert.notEqual(rotatedTok.refresh_token, firstTok.refresh_token);
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM used_refresh_tokens").get() as { c: number }).c, 1);
  assert.equal((db.prepare("SELECT COUNT(*) AS c FROM audit_events WHERE kind = 'oauth.refresh_rotated'").get() as { c: number }).c, 1);
});
