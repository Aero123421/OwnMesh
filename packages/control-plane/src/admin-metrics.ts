/**
 * `GET /v2/admin/metrics` (#375): structured, non-console diagnostics for the
 * owner/admin. Everything here is read from memory or a Durable Object — no
 * D1 query and no D1 write — so the endpoint keeps answering while D1 is
 * degraded, and it never returns secrets, tokens, or device identifiers.
 */
import { lockdownActive, type LockdownRecord } from "./lockdown-coordinator.ts";
import { peekBudget, quotaDiagnostics } from "./quota-guard.ts";
import { SqlStore, type ControlPlaneStore } from "./store.ts";
import { SERVICE_NAME, SERVICE_VERSION } from "./util.ts";

export type MetricsEnv = {
  OWNMESH_D1_DAILY_WRITE_ROWS?: string;
  OWNMESH_DEGRADED_MODE?: string;
  AUDIT_LEDGER?: unknown;
  AUDIT_ARCHIVE?: unknown;
  OWNMESH_BREAK_GLASS_PUBKEY?: string;
};

export async function adminMetrics(
  env: MetricsEnv,
  store: ControlPlaneStore,
  readLockdown: () => Promise<LockdownRecord | null>,
  nowMs = Date.now(),
): Promise<Record<string, unknown>> {
  const quota = quotaDiagnostics(env, nowMs);
  const budget = peekBudget(store, env, nowMs);
  let lockdown: Record<string, unknown>;
  try {
    const record = await readLockdown();
    lockdown = record
      ? { bound: true, active: lockdownActive(record, nowMs), epoch: record.epoch, revocation_pending: record.revocation_pending }
      : { bound: false, active: false };
  } catch {
    lockdown = { bound: true, active: null, error: "lockdown_state_unavailable" };
  }
  return {
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    generated_at: new Date(nowMs).toISOString(),
    quota,
    d1_telemetry: store instanceof SqlStore ? store.getD1TelemetrySnapshot() : null,
    budget: { mode: budget.mode, source: budget.source, reset_at: budget.resetAt, probe_category: budget.probeCategory ?? null },
    lockdown,
    bindings: {
      audit_ledger: Boolean(env.AUDIT_LEDGER),
      audit_archive: Boolean(env.AUDIT_ARCHIVE),
      break_glass_configured: /^[0-9a-fA-F]{64}$/.test((env.OWNMESH_BREAK_GLASS_PUBKEY ?? "").trim()),
    },
  };
}
