/**
 * In-room completion waiters (#359).
 *
 * A synchronous MCP tool call used to sleep 100ms, read D1, then sleep out the
 * rest of its 1s budget before a second read. DeviceRoom now holds a bounded
 * waiter per correlation and resolves it the moment the device result has been
 * CAS-committed to the operation authority, so the Worker reads the store once
 * right after completion. A wake-up is only a hint: the Worker still treats the
 * authoritative store row as the result.
 */

/** Upper bound on concurrently parked waiters per room (memory + timer bound). */
export const MAX_COMPLETION_WAITERS = 256;
/** Hard cap on a single wait; below the Worker's DeviceRoom route timeout. */
export const MAX_COMPLETION_WAIT_MS = 8_000;

export type CompletionOutcome = "completed" | "timeout" | "not_pending" | "saturated" | "closed";

type Waiter = {
  resolve: (outcome: CompletionOutcome) => void;
  timer: ReturnType<typeof setTimeout>;
};

export class CompletionWaiters {
  private readonly waiters = new Map<string, Set<Waiter>>();
  private count = 0;

  get size(): number {
    return this.count;
  }

  /**
   * Park until `notify(correlationId)` or the deadline. `isPending` is checked
   * synchronously first: a result that committed before the wait began is
   * reported as `not_pending` so the caller reads the store immediately.
   */
  wait(correlationId: string, waitMs: number, isPending: () => boolean): Promise<CompletionOutcome> {
    if (!isPending()) return Promise.resolve("not_pending");
    const ms = Math.min(MAX_COMPLETION_WAIT_MS, Math.max(0, Math.floor(waitMs)));
    if (ms === 0) return Promise.resolve("timeout");
    if (this.count >= MAX_COMPLETION_WAITERS) return Promise.resolve("saturated");
    return new Promise<CompletionOutcome>((resolve) => {
      const set = this.waiters.get(correlationId) ?? new Set<Waiter>();
      const waiter: Waiter = {
        resolve: (outcome) => {
          clearTimeout(waiter.timer);
          if (set.delete(waiter)) this.count -= 1;
          if (set.size === 0 && this.waiters.get(correlationId) === set) this.waiters.delete(correlationId);
          resolve(outcome);
        },
        timer: setTimeout(() => waiter.resolve("timeout"), ms),
      };
      set.add(waiter);
      this.count += 1;
      this.waiters.set(correlationId, set);
    });
  }

  /** Wake every waiter for one correlation (after the authoritative commit). */
  notify(correlationId: string): number {
    const set = this.waiters.get(correlationId);
    if (!set) return 0;
    const parked = [...set];
    for (const waiter of parked) waiter.resolve("completed");
    return parked.length;
  }

  /** Release everything (storage failure / socket teardown); never leaks timers. */
  closeAll(): void {
    for (const set of [...this.waiters.values()]) {
      for (const waiter of [...set]) waiter.resolve("closed");
    }
    this.waiters.clear();
    this.count = 0;
  }
}
