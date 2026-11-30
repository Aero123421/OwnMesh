/**
 * #375 3-tier quota defense: threshold transitions, the passive isolate write
 * meter, escalation-only budget modes, and `GET /v2/admin/metrics`.
 */
import assert from "node:assert/strict";
import test from "node:test";
import worker, { __setTestStore } from "./index.ts";
import { D1WriteMeter, isolateD1WriteMeter } from "./d1-telemetry.ts";
import {
  applyQuotaTier,
  checkBudget,
  classifyQuotaTier,
  peekBudget,
  quotaDiagnostics,
  utcResetIso,
  type BudgetState,
} from "./quota-guard.ts";
import { MemoryStore } from "./store.ts";

const ctx = {} as ExecutionContext;
const NOON = Date.UTC(2026, 10, 30, 12, 0, 0);

test("tier thresholds: <70 normal, 70–84 warn, 85–94 read_only, >=95 auth_only", () => {
  const cases: Array<[number, string]> = [
    [0, "normal"], [69.9, "normal"], [70, "warn"], [84.9, "warn"], [85, "read_only"],
    [94.9, "read_only"], [95, "auth_only"], [100, "auth_only"], [Number.NaN, "normal"],
  ];
  for (const [pct, tier] of cases) assert.equal(classifyQuotaTier(pct), tier, String(pct));
});

test("passive meter drives the tier, a quota error holds auth_only briefly, and UTC midnight resets", () => {
  const meter = new D1WriteMeter();
  const env = { OWNMESH_D1_DAILY_WRITE_ROWS: "1000" };
  const tierAt = (now = NOON) => quotaDiagnostics(env, now, meter).tier;
  assert.equal(tierAt(), "normal");
  meter.observe({ ok: true, rowsWritten: 700 }, NOON);
  assert.equal(tierAt(), "warn");
  meter.observe({ ok: true, rowsWritten: 150 }, NOON);
  assert.equal(tierAt(), "read_only");
  meter.observe({ ok: true, rowsWritten: 100 }, NOON);
  const diag = quotaDiagnostics(env, NOON, meter);
  assert.deepEqual([diag.tier, diag.used_pct, diag.rows_written_today, diag.usage_source], ["auth_only", 95, 950, "isolate_lower_bound"]);
  // Failed writes add no rows; a quota error forces auth_only for a bounded hold.
  const fresh = new D1WriteMeter();
  fresh.observe({ ok: false, errorCategory: "quota_exceeded" }, NOON);
  assert.equal(quotaDiagnostics(env, NOON + 1000, fresh).tier, "auth_only");
  assert.equal(quotaDiagnostics(env, NOON + 61_000, fresh).tier, "normal");
  // A new UTC day starts from zero.
  assert.equal(tierAt(NOON + 12 * 3600_000 + 1), "normal");
  assert.equal(quotaDiagnostics({}, NOON, new D1WriteMeter()).daily_write_rows, 100_000);
});

test("quota tiers only escalate budget modes, never relax them", () => {
  const base: BudgetState = { mode: "normal", source: "probe", resetAt: utcResetIso(NOON), checkedAt: NOON };
  assert.equal(applyQuotaTier(base, "warn"), base, "warn is diagnostic only");
  assert.deepEqual(applyQuotaTier(base, "read_only"), { ...base, mode: "read_only", source: "quota_tier" });
  assert.equal(applyQuotaTier({ ...base, mode: "auth_only" }, "read_only").mode, "auth_only");
});

test("checkBudget and the read-only peekBudget escalate on the isolate meter", async () => {
  isolateD1WriteMeter.reset();
  try {
    const store = new MemoryStore();
    const env = { OWNMESH_D1_DAILY_WRITE_ROWS: "100" };
    isolateD1WriteMeter.observe({ ok: true, rowsWritten: 90 });
    assert.equal((await checkBudget(store, env)).mode, "read_only");
    let probes = 0;
    store.probeWriteReadiness = async () => {
      probes += 1;
      return { ok: true };
    };
    const peeked = peekBudget(new MemoryStore(), env);
    assert.deepEqual([peeked.mode, peeked.source], ["read_only", "quota_tier"]);
    assert.equal(probes, 0);
  } finally {
    isolateD1WriteMeter.reset();
  }
});

test("GET /v2/admin/metrics is admin-only and reports tier, budget, and lockdown state", async () => {
  isolateD1WriteMeter.reset();
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const admin = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read ownmesh.admin");
  const reader = await store.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.read");
  __setTestStore(store);
  try {
    const env = { SESSION_SECRET: "metrics-test-secret-0000000000000000", OWNMESH_D1_DAILY_WRITE_ROWS: "1000" };
    const get = (token?: string) => worker.fetch(new Request("https://cp.test/v2/admin/metrics", {
      headers: token ? { authorization: `Bearer ${token}` } : {},
    }), env as never, ctx);
    assert.equal((await get()).status, 401);
    assert.equal((await get(reader.access_token)).status, 403);
    isolateD1WriteMeter.observe({ ok: true, rowsWritten: 720 });
    const res = await get(admin.access_token);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store, no-cache");
    const body = (await res.json()) as {
      quota: { tier: string; used_pct: number; thresholds: Record<string, number> };
      budget: { mode: string };
      lockdown: { bound: boolean; active: boolean };
    };
    assert.deepEqual([body.quota.tier, body.quota.used_pct], ["warn", 72]);
    assert.deepEqual(body.quota.thresholds, { warn: 70, read_only: 85, auth_only: 95 });
    assert.equal(body.budget.mode, "normal");
    assert.deepEqual(body.lockdown, { bound: false, active: false });
    isolateD1WriteMeter.observe({ ok: true, rowsWritten: 240 });
    const escalated = (await (await get(admin.access_token)).json()) as { quota: { tier: string }; budget: { mode: string; source: string } };
    assert.deepEqual([escalated.quota.tier, escalated.budget.mode, escalated.budget.source], ["auth_only", "auth_only", "quota_tier"]);
  } finally {
    __setTestStore(null);
    isolateD1WriteMeter.reset();
  }
});
