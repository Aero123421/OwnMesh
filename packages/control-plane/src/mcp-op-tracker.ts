/**
 * In-memory cache for MCP operations (Worker isolate / test process).
 * NOT authoritative — D1/MemoryStore mcp_operations is the source of truth.
 *
 * #338: the isolate-global default instance used to grow without bound and
 * held each operation's full `data` (up to 256 KiB plus a ~900 KiB dispatch
 * outbox), which can exhaust the 128 MiB Workers heap under sustained load.
 * Entries are now a bounded LRU of lightweight summaries: `data` is dropped
 * because no production path reads it back from the cache.
 */
import { nowIso } from "./util.ts";

/** Minimal shape the tracker caches; the MCP layer stores `TrackedOperation`. */
export type TrackedOperationLike = {
  operation_id: string;
  data?: Record<string, unknown>;
  updated_at?: string;
};

export const OPERATION_TRACKER_MAX_ENTRIES = 256;

export class OperationTracker<T extends TrackedOperationLike = TrackedOperationLike> {
  private readonly ops = new Map<string, T>();
  private readonly maxEntries: number;

  constructor(maxEntries = OPERATION_TRACKER_MAX_ENTRIES) {
    this.maxEntries = maxEntries;
  }

  get size(): number {
    return this.ops.size;
  }

  put(op: T): void {
    const summary = { ...op, data: {} } as T;
    this.ops.delete(op.operation_id);
    this.ops.set(op.operation_id, summary);
    while (this.ops.size > this.maxEntries) {
      const oldest = this.ops.keys().next().value;
      if (oldest === undefined) break;
      this.ops.delete(oldest);
    }
  }

  get(id: string): T | undefined {
    const hit = this.ops.get(id);
    if (hit) {
      this.ops.delete(id);
      this.ops.set(id, hit);
    }
    return hit;
  }

  update(id: string, patch: Partial<T>): T | undefined {
    const cur = this.ops.get(id);
    if (!cur) return undefined;
    const next = { ...cur, ...patch, updated_at: nowIso() } as T;
    this.put(next);
    return this.ops.get(id);
  }

  clear(): void {
    this.ops.clear();
  }
}
