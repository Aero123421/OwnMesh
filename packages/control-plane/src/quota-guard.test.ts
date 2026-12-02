/**
 * Issue #224 plan F (P4): budget admission, degraded modes, and the write
 * probe that keeps /health/ready honest during quota exhaustion.
 */
import assert from "node:assert/strict";
import test from "node:test";
import worker, { __setTestStore } from "./index.ts";
import { MemoryStore } from "./store.ts";
import {
  checkBudget,
  peekBudget,
  resolveBudgetOverride,
  retryAfterSecondsForReset,
  secondsUntilUtcReset,
  TRANSIENT_RETRY_AFTER_SECONDS,
  utcResetIso,
  type BudgetState,
} from "./quota-guard.ts";
import { handleToken } from "./oauth.ts";
import { handleMcp } from "./mcp.ts";

const ctx = {} as ExecutionContext;

function fakeDeviceRoom(): DurableObjectNamespace {
  return {
    idFromName: () => ({}) as DurableObjectId,
    get: () =>
      ({
        fetch: async () => new Response(null, { status: 204 }),
      }) as unknown as DurableObjectStub,
  } as unknown as DurableObjectNamespace;
}

function readyEnv(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    DEVICE_ROOM: fakeDeviceRoom(),
    SESSION_SECRET: "test-session-secret-quota-guard-00",
    OWNER_TOKEN_HASH: "0".repeat(64),
    ...extra,
  };
}

test("resolveBudgetOverride accepts only known modes", () => {
  assert.equal(resolveBudgetOverride({}), null);
  assert.equal(resolveBudgetOverride({ OWNMESH_DEGRADED_MODE: "read_only" }), "read_only");
  assert.equal(resolveBudgetOverride({ OWNMESH_DEGRADED_MODE: "auth_only" }), "auth_only");
  assert.equal(resolveBudgetOverride({ OWNMESH_DEGRADED_MODE: "normal" }), null);
  assert.equal(resolveBudgetOverride({ OWNMESH_DEGRADED_MODE: "bogus" }), null);
});

test("UTC reset helpers point at the next midnight", () => {
  const atNoon = Date.UTC(2026, 8, 5, 12, 0, 0);
  assert.equal(secondsUntilUtcReset(atNoon), 12 * 3600);
  assert.equal(utcResetIso(atNoon), "2026-09-06T00:00:00.000Z");
  const secs = secondsUntilUtcReset();
  assert.ok(secs >= 0 && secs <= 86400);
});

test("checkBudget honors override, probe, and failure", async () => {
  const store = new MemoryStore();
  const overridden = await checkBudget(store, { OWNMESH_DEGRADED_MODE: "read_only" });
  assert.equal(overridden.mode, "read_only");
  assert.equal(overridden.source, "env");

  const normal = await checkBudget(new MemoryStore(), {});
  assert.equal(normal.mode, "normal");
  assert.equal(normal.source, "probe");

  const quotaStore = new MemoryStore();
  quotaStore.probeWriteReadiness = async () => ({ ok: false, category: "quota_exceeded" });
  const exhausted = await checkBudget(quotaStore, {});
  assert.equal(exhausted.mode, "auth_only");
  assert.equal(exhausted.probeCategory, "quota_exceeded");
  assert.match(exhausted.resetAt, /T00:00:00\.000Z/);

  const brokenStore = new MemoryStore();
  brokenStore.probeWriteReadiness = async () => {
    throw new Error("d1_down");
  };
  const broken = await checkBudget(brokenStore, {});
  assert.equal(broken.mode, "auth_only");
  assert.equal(broken.probeCategory, "unknown");
});

async function mcpCall(
  store: MemoryStore,
  token: string,
  name: string,
  args: Record<string, unknown>,
  budgetState?: BudgetState,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const res = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
    }),
    store,
    new URL("https://cp.test/mcp"),
    undefined,
    budgetState ? { budgetState } : {},
  );
  return { status: res.status, body: (await res.json()) as Record<string, unknown> };
}

test("degraded modes gate MCP calls by risk class", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const issued = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.device ownmesh.read ownmesh.write ownmesh.exec");
  const future = utcResetIso(Date.now() + 1000);

  const readOnly: BudgetState = { mode: "read_only", source: "env", resetAt: future, checkedAt: Date.now() };
  const authOnly: BudgetState = { mode: "auth_only", source: "probe", resetAt: future, checkedAt: Date.now(), probeCategory: "quota_exceeded" };

  // Reads stay available in read_only.
  const readOk = await mcpCall(store, issued.access_token, "ownmesh_list_devices", {}, readOnly);
  assert.equal(readOk.status, 200);

  // Side effects are rejected with a structured non-retryable error.
  const writeBlocked = await mcpCall(store, issued.access_token, "ownmesh_fs_write", { device_id: "dev_x" }, readOnly);
  const writeErr = (writeBlocked.body.error as { code: number; data: { code: string; retryable: boolean; reset_at: string; mode: string } }).data;
  assert.equal(writeErr.code, "OWNMESH_QUOTA_SIDE_EFFECT_DISABLED");
  assert.equal(writeErr.retryable, false);
  assert.equal(writeErr.reset_at, future);
  assert.equal(writeErr.mode, "read_only");

  // auth_only without room coverage rejects even reads with transient 503
  // (retryable, never credential loss). Issue #227.
  const readBlocked = await mcpCall(store, issued.access_token, "ownmesh_list_devices", {}, authOnly);
  assert.equal(readBlocked.status, 503);
  const blockedErr = readBlocked.body.error as { message: string; data: Record<string, unknown> };
  assert.equal(blockedErr.message, "temporarily_unavailable");
  const blockedData = blockedErr.data as {
    reason: string; retryable: boolean; reset_at: string; mode: string;
  };
  assert.equal(blockedData.reason, "d1_write_quota_exceeded");
  assert.equal(blockedData.retryable, true);
  assert.equal(blockedData.reset_at, future);
  assert.equal(blockedData.mode, "auth_only");
  assert.ok("diagnostic_id" in blockedErr.data);

  // Normal mode is unaffected.
  const normal = await mcpCall(store, issued.access_token, "ownmesh_list_devices", {});
  assert.equal(normal.status, 200);
});

test("OAuth token endpoint fails fast with Retry-After in auth_only", async () => {
  const store = new MemoryStore();
  const future = utcResetIso(Date.now() + 1000);
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "rtk_x" }),
    }),
    store,
    { budget: { mode: "auth_only", source: "probe", resetAt: future, checkedAt: Date.now() } },
  );
  assert.equal(res.status, 503);
  assert.equal(res.headers.get("retry-after"), String(secondsUntilUtcReset()));
  const body = (await res.json()) as { error: string };
  assert.equal(body.error, "temporarily_unavailable");

  // Normal mode passes the gate (then fails on the bogus grant, proving the
  // gate — not the grant — decided the 503 above).
  const normal = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: "rtk_x" }),
    }),
    store,
  );
  assert.notEqual(normal.status, 503);
});

test("/health/ready reports budget state and fails on auth_only", async () => {
  const store = new MemoryStore();
  __setTestStore(store);
  try {
    const ok = await worker.fetch(new Request("https://cp.test/health/ready"), readyEnv(), ctx);
    assert.equal(ok.status, 200);
    const okBody = (await ok.json()) as {
      auth_write_ready: boolean;
      budget_mode: string;
      budget_reset_at: string;
    };
    assert.equal(okBody.auth_write_ready, true);
    assert.equal(okBody.budget_mode, "normal");
    assert.match(okBody.budget_reset_at, /T00:00:00\.000Z/);

    const degraded = await worker.fetch(
      new Request("https://cp.test/health/ready"),
      readyEnv({ OWNMESH_DEGRADED_MODE: "auth_only" }),
      ctx,
    );
    assert.equal(degraded.status, 503);
    const degradedBody = (await degraded.json()) as {
      status: string;
      auth_write_ready: boolean;
      budget_mode: string;
    };
    assert.equal(degradedBody.status, "not_ready");
    assert.equal(degradedBody.auth_write_ready, false);
    assert.equal(degradedBody.budget_mode, "auth_only");
  } finally {
    __setTestStore(null);
  }
});

test("/health/ready surfaces a write path's failing probe without probing itself", async () => {
  const store = new MemoryStore();
  let probes = 0;
  store.probeWriteReadiness = async () => {
    probes += 1;
    return { ok: false, category: "quota_exceeded" };
  };
  __setTestStore(store);
  try {
    // #375: readiness is read-only; before any write path probes, it reports default.
    const before = await worker.fetch(new Request("https://cp.test/health/ready"), readyEnv(), ctx);
    assert.equal(before.status, 200);
    assert.equal(probes, 0, "/health/ready must never run the D1 write probe");
    // A write path (OAuth/MCP admission) probes and caches the failure...
    await checkBudget(store, readyEnv());
    assert.equal(probes, 1);
    // ...which readiness then reports, still without probing.
    const res = await worker.fetch(new Request("https://cp.test/health/ready"), readyEnv(), ctx);
    assert.equal(probes, 1);
    assert.equal(res.status, 503);
    const body = (await res.json()) as {
      status: string;
      auth_write_ready: boolean;
      budget_mode: string;
      budget_probe_category: string;
    };
    assert.equal(body.status, "not_ready");
    assert.equal(body.auth_write_ready, false);
    assert.equal(body.budget_mode, "auth_only");
    assert.equal(body.budget_probe_category, "quota_exceeded");
    // The failure outlives the 30 s cache: an idle exhausted instance stays not-ready until reset...
    assert.equal(peekBudget(store, readyEnv(), Date.now() + 31_000).mode, "auth_only");
    // ...or until a write path's probe succeeds again.
    store.probeWriteReadiness = async () => ({ ok: true });
    await checkBudget(store, readyEnv(), Date.now() + 31_000);
    assert.equal(peekBudget(store, readyEnv(), Date.now() + 31_000).mode, "normal");
  } finally {
    __setTestStore(null);
  }
});

test("degraded admission precedes the D1 audit write (no write on reject)", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const issued = await store.issueTokens("client_ownmesh_cli", "prin_audit_order", "ownmesh.device ownmesh.read ownmesh.write ownmesh.exec");
  const future = utcResetIso(Date.now() + 1000);
  const authOnly: BudgetState = { mode: "auth_only", source: "probe", resetAt: future, checkedAt: Date.now(), probeCategory: "quota_exceeded" };
  const before = await store.listAudit(issued.tenant_id, 50);
  const blocked = await mcpCall(store, issued.access_token, "ownmesh_list_devices", {}, authOnly);
  assert.equal(blocked.status, 503);
  const after = await store.listAudit(issued.tenant_id, 50);
  assert.equal(after.length, before.length, "degraded reject must not spend a D1 audit write");
});

test("scheduled() drains retention through the injected store", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  __setTestStore(store);
  try {
    // No DB binding -> no-op, never throws.
    await worker.scheduled(
      {} as ScheduledEvent,
      {} as unknown as Parameters<typeof worker.scheduled>[1],
    );
    // DB present -> sweep runs against the injected store.
    await worker.scheduled(
      {} as ScheduledEvent,
      { ...readyEnv(), DB: {} } as unknown as Parameters<typeof worker.scheduled>[1],
    );
  } finally {
    __setTestStore(null);
  }
});

test("f04: transient D1 outage uses bounded short Retry-After while daily quota keeps UTC midnight", async () => {
  const at0030 = Date.UTC(2026, 8, 5, 0, 0, 30);

  // 1. Transient D1 probe failure at 00:00:30 UTC -> short bounded reset (<= 30s, NOT 86370s).
  const transientStore = new MemoryStore();
  transientStore.probeWriteReadiness = async () => ({ ok: false, category: "transient_unavailable" });
  const transientState = await checkBudget(transientStore, {}, at0030);
  assert.equal(transientState.mode, "auth_only");
  assert.equal(transientState.probeCategory, "transient_unavailable");
  const transientRetryAfter = retryAfterSecondsForReset(transientState.resetAt, at0030);
  assert.equal(transientRetryAfter, TRANSIENT_RETRY_AFTER_SECONDS);
  assert.ok(transientRetryAfter > 0 && transientRetryAfter <= 30, `expected bounded short Retry-After, got ${transientRetryAfter}`);
  // Sub-second or just-elapsed finite transient resetAt must clamp to 1s (never fall back to 24h UTC midnight).
  const resetMs = Date.parse(transientState.resetAt);
  assert.equal(retryAfterSecondsForReset(transientState.resetAt, resetMs - 500), 1);
  assert.equal(retryAfterSecondsForReset(transientState.resetAt, resetMs + 5), 1);
  // Failed transient probe expires cleanly instead of pinning /health/ready until UTC midnight.
  assert.equal(
    peekBudget(transientStore, {}, at0030 + (TRANSIENT_RETRY_AFTER_SECONDS + 20) * 1000).mode,
    "normal",
  );

  // 2. Genuine daily quota exhaustion at 00:00:30 UTC -> UTC midnight reset (86370s).
  const quotaStore = new MemoryStore();
  quotaStore.probeWriteReadiness = async () => ({ ok: false, category: "quota_exceeded" });
  const quotaState = await checkBudget(quotaStore, {}, at0030);
  assert.equal(quotaState.mode, "auth_only");
  assert.equal(retryAfterSecondsForReset(quotaState.resetAt, at0030), 86370);

  // 3. Mid-exchange transient D1 throw in handleToken returns short Retry-After (inside 60s receipt window).
  const base = new MemoryStore();
  await base.ensureBootstrap();
  const issued = await base.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
  const transientFault = new Proxy(base, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver) as unknown;
      if (typeof value === "function" && String(prop) === "rotateRefresh") {
        return () => {
          throw new Error("D1_ERROR: database is busy");
        };
      }
      return typeof value === "function" ? (value as (...args: never[]) => unknown).bind(target) : value;
    },
  });
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: "client_ownmesh_cli",
        refresh_token: issued.refresh_token,
      }),
    }),
    transientFault,
  );
  assert.equal(res.status, 503);
  const retryHeader = Number(res.headers.get("retry-after"));
  assert.ok(retryHeader >= 1 && retryHeader <= 30, `expected <=30s Retry-After, got ${retryHeader}`);
  const body = (await res.json()) as { reason: string; retry_after_seconds: number };
  assert.equal(body.reason, "d1_unavailable");
  assert.equal(body.retry_after_seconds, retryHeader);

  // 4. /health/ready exposes budget_source so callers distinguish default vs probe vs env.
  const readyStore = new MemoryStore();
  __setTestStore(readyStore);
  try {
    const r = await worker.fetch(new Request("https://cp.test/health/ready"), readyEnv(), ctx);
    const rBody = (await r.json()) as { budget_source: string };
    assert.equal(rBody.budget_source, "default");
  } finally {
    __setTestStore(null);
  }
});
