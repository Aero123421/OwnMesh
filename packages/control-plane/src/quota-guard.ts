/**
 * D1 write-budget admission and degraded modes for Issue #224 (P4).
 *
 * The #224 outage was operation traffic exhausting the shared account-level
 * D1 write budget, after which even OAuth authorize transactions failed while
 * /health stayed green. This module gives that failure a name, a probe, and
 * explicit degradation semantics:
 *
 * - normal: everything allowed.
 * - read_only (operator override): side-effect tools rejected with a
 *   structured, non-retryable-until-reset error; reads attempted.
 * - auth_only (probe-detected D1 write exhaustion or operator override):
 *   MCP calls fail fast without attempting D1 writes (except room-covered
 *   reads); OAuth authorize/token endpoints answer 503 with Retry-After.
 *
 * No new durable state: the probe is one single-row upsert cached briefly
 * per isolate and runs only on write paths (OAuth/MCP); `/health/ready` reads
 * `peekBudget`, which never touches D1. A passive isolate-wide write meter adds
 * the #375 3-tier quota classification (warn / read_only / auth_only), which
 * can only escalate a mode. Retry-After always points at the next UTC midnight
 * (the D1 daily-budget reset). Nothing secret-bearing is ever returned.
 */

import type { D1ErrorCategory } from "./d1-errors.ts";
import { isolateD1WriteMeter, type D1WriteMeter } from "./d1-telemetry.ts";
import type { ControlPlaneStore } from "./store.ts";

export type BudgetMode = "normal" | "read_only" | "auth_only";

export type BudgetState = {
  mode: BudgetMode;
  /** Why this mode holds: operator override, live probe, quota tier, or default. */
  source: "env" | "probe" | "quota_tier" | "default";
  /** Next UTC midnight: when a quota-driven mode may lift. */
  resetAt: string;
  checkedAt: number;
  probeCategory?: D1ErrorCategory;
};

/** Operator override; unknown values are ignored (fail safe to probe). */
export function resolveBudgetOverride(env: { OWNMESH_DEGRADED_MODE?: string }): BudgetMode | null {
  const raw = (env.OWNMESH_DEGRADED_MODE || "").trim().toLowerCase();
  if (raw === "read_only" || raw === "auth_only") return raw;
  if (raw === "normal" || raw === "") return null;
  return null;
}

/** Seconds from now until the next UTC midnight (D1 budget reset). */
export function secondsUntilUtcReset(nowMs = Date.now()): number {
  const now = new Date(nowMs);
  const reset = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1);
  return Math.max(0, Math.floor((reset - nowMs) / 1000));
}

/**
 * Issue #227 SHOULD-3: single Retry-After source for degraded 503s.
 *
 * D1 daily budget resets at UTC midnight (`BudgetState.resetAt`), so every
 * OAuth/MCP `retry_after_seconds` is the clamped diff to that reset (cap
 * 86400 so a far-future/malformed reset never pins a client). Callers without
 * a budget (mid-exchange storage throw) pass the UTC-midnight ISO for the
 * same instant — numerically identical to `secondsUntilUtcReset()` but
 * truthful to the `reset_at` they also return. Missing/invalid/expired resets
 * fall back to `secondsUntilUtcReset()` rather than a fixed 60s hint.
 */
export function retryAfterSecondsForReset(resetAt?: string, nowMs = Date.now()): number {
  if (resetAt) {
    const parsed = Date.parse(resetAt);
    if (Number.isFinite(parsed)) {
      const diff = Math.floor((parsed - nowMs) / 1000);
      if (diff > 0) return Math.min(86400, diff);
      // Sub-second or just-elapsed finite reset (e.g. final 1s of a 15s transient
      // window): clamp to 1s instead of falling through to 24h UTC midnight.
      return 1;
    }
  }
  return Math.min(86400, secondsUntilUtcReset(nowMs));
}

/**
 * Bounded retry window for transient D1 outages (not daily quota exhaustion).
 * Keeps clients inside the 30 s probe cache and 60 s refresh receipt window
 * instead of pinning them until UTC midnight.
 */
export const TRANSIENT_RETRY_AFTER_SECONDS = 15;

export function utcResetIso(nowMs = Date.now()): string {
  const now = new Date(nowMs);
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1)).toISOString();
}

/**
 * Reset timestamp for a degraded 503 category:
 * - daily quota exhaustion (`quota_exceeded` / unspecified) -> next UTC midnight;
 * - transient/non-quota storage failures -> short bounded retry window.
 */
export function resetIsoForCategory(category?: D1ErrorCategory, nowMs = Date.now()): string {
  if (category === "quota_exceeded" || category === undefined) {
    return utcResetIso(nowMs);
  }
  return new Date(nowMs + TRANSIENT_RETRY_AFTER_SECONDS * 1000).toISOString();
}

// ---------------------------------------------------------------------------
// 3-tier quota defense (#375)
// ---------------------------------------------------------------------------

/** `<70%` normal, `70–84%` warn, `85–94%` read_only, `>=95%` auth_only. */
export type QuotaTier = "normal" | "warn" | "read_only" | "auth_only";
export const QUOTA_TIER_THRESHOLDS = { warn: 70, read_only: 85, auth_only: 95 } as const;
/** D1 Free daily rows-written allowance; operators on paid plans raise it. */
export const DEFAULT_D1_DAILY_WRITE_ROWS = 100_000;
const QUOTA_ERROR_HOLD_MS = 60_000;

export function classifyQuotaTier(usedPct: number): QuotaTier {
  if (!Number.isFinite(usedPct) || usedPct < QUOTA_TIER_THRESHOLDS.warn) return "normal";
  if (usedPct < QUOTA_TIER_THRESHOLDS.read_only) return "warn";
  if (usedPct < QUOTA_TIER_THRESHOLDS.auth_only) return "read_only";
  return "auth_only";
}

export function parseDailyWriteRows(raw?: string): number {
  const n = Number((raw ?? "").trim());
  return Number.isSafeInteger(n) && n > 0 ? n : DEFAULT_D1_DAILY_WRITE_ROWS;
}

export type QuotaDiagnostics = {
  tier: QuotaTier;
  used_pct: number;
  rows_written_today: number;
  daily_write_rows: number;
  /** Isolate-local count: a lower bound, so the tier can only lag, never over-restrict. */
  usage_source: "isolate_lower_bound";
  quota_error_observed: boolean;
  reset_at: string;
  thresholds: typeof QUOTA_TIER_THRESHOLDS;
};

/** Passive diagnostics: reads the in-memory meter only, never D1. */
export function quotaDiagnostics(
  env: { OWNMESH_D1_DAILY_WRITE_ROWS?: string },
  nowMs = Date.now(),
  meter: D1WriteMeter = isolateD1WriteMeter,
): QuotaDiagnostics {
  const daily = parseDailyWriteRows(env.OWNMESH_D1_DAILY_WRITE_ROWS);
  const reading = meter.read(nowMs);
  const usedPct = Math.min(100, Math.round((reading.rows_written_today / daily) * 1000) / 10);
  // A D1 quota error holds auth_only briefly; the next write re-observes it.
  const observed = reading.quota_error_at_ms !== null && nowMs - reading.quota_error_at_ms < QUOTA_ERROR_HOLD_MS;
  return {
    tier: observed ? "auth_only" : classifyQuotaTier(usedPct),
    used_pct: usedPct,
    rows_written_today: reading.rows_written_today,
    daily_write_rows: daily,
    usage_source: "isolate_lower_bound",
    quota_error_observed: observed,
    reset_at: utcResetIso(nowMs),
    thresholds: QUOTA_TIER_THRESHOLDS,
  };
}

const MODE_RANK: Record<BudgetMode, number> = { normal: 0, read_only: 1, auth_only: 2 };

/** Escalate (never relax) a budget state to the mode its quota tier demands. */
export function applyQuotaTier(state: BudgetState, tier: QuotaTier, nowMs?: number): BudgetState {
  const tierMode: BudgetMode = tier === "auth_only" ? "auth_only" : tier === "read_only" ? "read_only" : "normal";
  return MODE_RANK[tierMode] > MODE_RANK[state.mode]
    ? { ...state, mode: tierMode, source: "quota_tier", resetAt: nowMs !== undefined ? utcResetIso(nowMs) : state.resetAt }
    : state;
}

const BUDGET_CACHE_TTL_MS = 30_000;
type BudgetCacheEntry = { at: number; state: BudgetState };
const budgetCache = new WeakMap<object, BudgetCacheEntry>();
/** Last failed write probe, held until its UTC reset or a later successful probe. */
const failedProbe = new WeakMap<object, BudgetState>();
/** Concurrent checks share one probe (mirrors schemaReadinessFor). */
const budgetPending = new WeakMap<object, { at: number; pending: Promise<BudgetState> }>();

function budgetCacheKey(store: ControlPlaneStore, env: object): object {
  return (env as { DB?: object }).DB || store;
}

/**
 * Read-only budget view for `/health/ready` (#375): env override, else the
 * state a write path last probed, else default — then the quota tier. It
 * never issues a D1 write (or any D1 query).
 */
export function peekBudget(
  store: ControlPlaneStore,
  env: { OWNMESH_DEGRADED_MODE?: string; OWNMESH_D1_DAILY_WRITE_ROWS?: string; DB?: object },
  nowMs = Date.now(),
): BudgetState {
  const override = resolveBudgetOverride(env);
  const key = budgetCacheKey(store, env);
  const cached = budgetCache.get(key);
  const failed = failedProbe.get(key);
  const base: BudgetState = override
    ? { mode: override, source: "env", resetAt: utcResetIso(nowMs), checkedAt: nowMs }
    : cached && nowMs >= cached.at && nowMs - cached.at < BUDGET_CACHE_TTL_MS &&
        (cached.state.mode === "normal" || nowMs < Date.parse(cached.state.resetAt))
      ? cached.state
      : failed && nowMs < Date.parse(failed.resetAt)
        ? failed
        : { mode: "normal", source: "default", resetAt: utcResetIso(nowMs), checkedAt: nowMs };
  return applyQuotaTier(base, quotaDiagnostics(env, nowMs).tier, nowMs);
}

/**
 * Current budget mode for write paths (OAuth, MCP). Env override wins;
 * otherwise a cached single-row D1 write probe decides, and the passive
 * quota tier can only escalate the result. Any probe failure degrades to auth_only (D1 cannot
 * take writes, and MCP requires durable writes), with the raw category kept
 * for readiness reporting only.
 */
export async function checkBudget(
  store: ControlPlaneStore,
  env: { OWNMESH_DEGRADED_MODE?: string; OWNMESH_D1_DAILY_WRITE_ROWS?: string; DB?: object },
  nowMs = Date.now(),
): Promise<BudgetState> {
  return applyQuotaTier(await probedBudget(store, env, nowMs), quotaDiagnostics(env, nowMs).tier, nowMs);
}

async function probedBudget(
  store: ControlPlaneStore,
  env: { OWNMESH_DEGRADED_MODE?: string; DB?: object },
  nowMs: number,
): Promise<BudgetState> {
  const override = resolveBudgetOverride(env);
  if (override) {
    return {
      mode: override,
      source: "env",
      resetAt: utcResetIso(nowMs),
      checkedAt: nowMs,
    };
  }
  const key = budgetCacheKey(store, env);
  const cached = budgetCache.get(key);
  if (
    cached &&
    nowMs >= cached.at &&
    nowMs - cached.at < BUDGET_CACHE_TTL_MS &&
    (cached.state.mode === "normal" || nowMs < Date.parse(cached.state.resetAt))
  ) {
    return cached.state;
  }
  const inflight = budgetPending.get(key);
  if (inflight && nowMs - inflight.at < BUDGET_CACHE_TTL_MS) return inflight.pending;
  const pending = (async (): Promise<BudgetState> => {
    let state: BudgetState;
    try {
      const probe = await store.probeWriteReadiness();
      state = probe.ok
        ? { mode: "normal", source: "probe", resetAt: utcResetIso(nowMs), checkedAt: nowMs }
        : {
          mode: "auth_only",
          source: "probe",
          resetAt: resetIsoForCategory(probe.category, nowMs),
          checkedAt: nowMs,
          probeCategory: probe.category,
        };
    } catch {
      state = {
        mode: "auth_only",
        source: "probe",
        resetAt: resetIsoForCategory("unknown", nowMs),
        checkedAt: nowMs,
        probeCategory: "unknown",
      };
    }
    budgetCache.set(key, { at: nowMs, state });
    if (state.mode === "normal") failedProbe.delete(key);
    else failedProbe.set(key, state);
    return state;
  })();
  budgetPending.set(key, { at: nowMs, pending });
  try {
    return await pending;
  } finally {
    if (budgetPending.get(key)?.pending === pending) budgetPending.delete(key);
  }
}
