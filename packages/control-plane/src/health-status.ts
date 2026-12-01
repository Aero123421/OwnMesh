import { lockdownActive } from "./lockdown-coordinator.ts";
import { lockdownState, type SreEnv } from "./sre-routes.ts";
import type { ControlPlaneStore, SchemaReadiness } from "./store.ts";

type StatusEnv = { DB?: unknown };
const STATUS_TTL_MS = 5_000;

type CacheEntry<T> = { checkedAt: number | null; pending: Promise<T> };
const readinessCache = new WeakMap<object, CacheEntry<SchemaReadiness>>();
const appliedCache = new WeakMap<object, CacheEntry<string[]>>();

function cachedStatus<T>(cache: WeakMap<object, CacheEntry<T>>, key: object, read: () => Promise<T>): Promise<T> {
  const now = Date.now();
  const existing = cache.get(key);
  if (existing && (existing.checkedAt === null || now - existing.checkedAt < STATUS_TTL_MS)) return existing.pending;
  const entry: CacheEntry<T> = {
    checkedAt: null,
    pending: read().then((result) => {
      entry.checkedAt = Date.now();
      return result;
    }).catch((error) => {
      if (cache.get(key) === entry) cache.delete(key);
      throw error;
    }),
  };
  cache.set(key, entry);
  return entry.pending;
}

function bindingKey(env: StatusEnv, store: ControlPlaneStore): object {
  return env.DB && typeof env.DB === "object" ? env.DB : store;
}

export function schemaReadinessFor(env: StatusEnv, store: ControlPlaneStore): Promise<SchemaReadiness> {
  return cachedStatus(readinessCache, bindingKey(env, store), () => store.schemaReadiness());
}

export async function migrationsStatus(env: StatusEnv, store: ControlPlaneStore) {
  const [applied, readiness] = await Promise.all([
    cachedStatus(appliedCache, bindingKey(env, store), () => store.appliedMigrations()),
    schemaReadinessFor(env, store),
  ]);
  return {
    applied,
    d1_bound: Boolean(env.DB),
    store_kind: store.kind,
    schema_ready: readiness.schema_ready,
    schema_checks: readiness.checks,
  };
}

export async function readinessLockdown(env: SreEnv): Promise<{ lockdown_active: boolean | null; lockdown_status?: string }> {
  try {
    const record = await lockdownState(env);
    return { lockdown_active: record !== null && lockdownActive(record) };
  } catch {
    return { lockdown_active: null, lockdown_status: "unavailable" };
  }
}
