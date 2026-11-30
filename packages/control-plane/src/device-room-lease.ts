/**
 * 5-minute D1-degraded device auth lease (#374).
 *
 * A DeviceRoom revalidates every frame against D1. When D1 has a transient
 * outage (`transient_unavailable`) or its write quota is exhausted
 * (`quota_exceeded`), severing every already-authenticated socket with 1013
 * turns a storage blip into a fleet-wide reconnect storm. The lease lets a
 * socket whose credentials D1 verified within the last 300 s keep its
 * connection through such errors.
 *
 * Bounds (fail closed everywhere else):
 * - only those two categories; `unknown`, schema, constraint, and query
 *   errors still fail closed;
 * - anchored to the last *successful* verification; degraded passes never
 *   extend it, so the lease cannot outlive 5 minutes of D1 silence;
 * - `contain()` / `lockdown()` revoke it and terminate sockets directly,
 *   without D1, so containment never waits for D1 to recover;
 * - the anchor is persisted at most once a minute (so hibernation does not
 *   drop it), which only ever makes the effective lease shorter.
 *
 * Degraded passes are buffered (bounded) and flushed as one audit event once
 * D1 verifies again.
 */
import { classifyD1Error, type D1ErrorCategory } from "./d1-errors.ts";
import type { ControlPlaneStore } from "./store.ts";
import { nowIso, randomId } from "./util.ts";

export const DEVICE_AUTH_LEASE_MS = 300_000;
const PERSIST_INTERVAL_MS = 60_000;
const LEASE_KEY = "sre:auth_lease";

type LeaseStorage = Pick<DurableObjectStorage, "get" | "put" | "delete">;

export type DegradedSummary = {
  count: number;
  first_at_ms: number;
  last_at_ms: number;
  categories: Partial<Record<D1ErrorCategory, number>>;
};

export class DeviceAuthLease {
  private readonly storage: LeaseStorage;
  private readonly now: () => number;
  private verifiedAtMs: number | null = null;
  private persistedAtMs = 0;
  private revokedAtMs = 0;
  private degraded: DegradedSummary | null = null;

  constructor(storage: LeaseStorage, now: () => number = Date.now) {
    this.storage = storage;
    this.now = now;
  }

  /** D1 verified every live session: (re)anchor the lease. */
  async grant(): Promise<void> {
    const now = this.now();
    this.verifiedAtMs = now;
    if (now - this.persistedAtMs < PERSIST_INTERVAL_MS) return;
    this.persistedAtMs = now;
    try {
      await this.storage.put(LEASE_KEY, now);
    } catch {
      /* in-memory anchor still holds; persistence only survives hibernation */
    }
  }

  /** True when this storage error may be ridden out under a live lease. */
  async covers(error: unknown): Promise<boolean> {
    const category = classifyD1Error(error);
    if (category !== "transient_unavailable" && category !== "quota_exceeded") return false;
    let anchor = this.verifiedAtMs;
    if (anchor === null) {
      try {
        const stored = await this.storage.get<number>(LEASE_KEY);
        anchor = typeof stored === "number" && Number.isFinite(stored) ? stored : null;
      } catch {
        anchor = null;
      }
    }
    const now = this.now();
    if (anchor === null || anchor <= this.revokedAtMs || now - anchor > DEVICE_AUTH_LEASE_MS || anchor > now) return false;
    this.verifiedAtMs = anchor;
    const d = this.degraded ?? { count: 0, first_at_ms: now, last_at_ms: now, categories: {} };
    d.count = Math.min(d.count + 1, 1_000_000);
    d.last_at_ms = now;
    d.categories[category] = (d.categories[category] ?? 0) + 1;
    this.degraded = d;
    return true;
  }

  /** Containment / lockdown: the lease never covers anything verified before now. */
  async revoke(): Promise<void> {
    this.revokedAtMs = this.now();
    this.verifiedAtMs = null;
    this.persistedAtMs = 0;
    try {
      await this.storage.delete(LEASE_KEY);
    } catch {
      /* revokedAtMs already rejects any stored anchor */
    }
  }

  /** Write buffered degraded passes as one audit event; re-buffer on failure. */
  async flushAudit(store: ControlPlaneStore, device: { id: string; tenant_id: string; principal_id: string }): Promise<void> {
    const summary = this.degraded;
    if (!summary) return;
    this.degraded = null;
    try {
      await store.appendAudit({
        id: randomId("aud_"),
        tenant_id: device.tenant_id,
        principal_id: device.principal_id,
        device_id: device.id,
        kind: "device.d1_degraded_lease",
        summary: `kept ${summary.count} authenticated frame(s) alive under the D1-degraded lease`,
        created_at: nowIso(),
        meta: { count: summary.count, first_at_ms: summary.first_at_ms, last_at_ms: summary.last_at_ms, ...summary.categories },
      });
    } catch {
      this.degraded = summary;
    }
  }

  /** Test/diagnostic view of the buffered summary. */
  get pendingDegraded(): DegradedSummary | null {
    return this.degraded;
  }
}
