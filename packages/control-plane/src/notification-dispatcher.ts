/**
 * Outbound approval webhook dispatcher (#389) and the single approval
 * notification entry point shared by the Worker and DeviceRoom.
 *
 * Delivery runs inside `ctx.waitUntil` / `state.waitUntil`. Attempt #1 is
 * immediate with a 5s timeout and never follows redirects (3xx dead-letters).
 * Retryable failures (408, 429, 5xx, network,
 * timeout) follow the bounded schedule +5s, +25s, +120s (±20% jitter, 429
 * honors Retry-After) and never past the approval's `expires_at`. Other 4xx
 * responses are dead-lettered at once. Because `waitUntil` keeps a request
 * alive for about 30 seconds, a retry whose start falls past
 * `WAIT_UNTIL_BUDGET_MS` is abandoned and reported as `abandoned`, not
 * attempted: in practice the +120s step needs a durable (alarm-driven) queue.
 */
import type { ControlPlaneStore } from "./store.ts";
import { decryptTargetField, type NotificationTargetRecord } from "./notification-targets.ts";
import { buildApprovalNotice, buildWebhookRequest, type ApprovalNotice } from "./webhook-adapters.ts";
import { cloudflareDohResolver, guardWebhookUrl, WEBHOOK_FETCH_REDIRECT, type DnsResolver } from "./webhook-ssrf.ts";
import { sendApprovalPush, vapidPublicKey, type PushEnv } from "./web-push.ts";

export const WEBHOOK_RETRY_SCHEDULE_MS = [5_000, 25_000, 120_000] as const;
export const WEBHOOK_ATTEMPT_TIMEOUT_MS = 5_000;
export const WEBHOOK_JITTER = 0.2;
/** Stay inside the ~30s Workers waitUntil window. */
export const WAIT_UNTIL_BUDGET_MS = 25_000;

export type AttemptOutcome =
  | { kind: "delivered"; status: number }
  | { kind: "retry"; status?: number; retryAfterMs?: number }
  | { kind: "dead_letter"; status?: number };

export type TargetResult = "delivered" | "dead_letter" | "expired" | "abandoned" | "rejected";

/** Retry-After as delay seconds or an HTTP-date; null when absent/invalid. */
export function parseRetryAfterMs(value: string | null, nowMs: number): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (/^\d{1,7}$/.test(trimmed)) return Number(trimmed) * 1000;
  const date = Date.parse(trimmed);
  return Number.isFinite(date) ? Math.max(0, date - nowMs) : null;
}

export function classifyResponse(status: number, retryAfter: string | null, nowMs: number): AttemptOutcome {
  if (status >= 200 && status < 300) return { kind: "delivered", status };
  if (status === 429) {
    const retryAfterMs = parseRetryAfterMs(retryAfter, nowMs);
    return retryAfterMs === null ? { kind: "retry", status } : { kind: "retry", status, retryAfterMs };
  }
  if (status === 408 || status >= 500) return { kind: "retry", status };
  return { kind: "dead_letter", status };
}

/**
 * Delay before retry number `failures` (0-based count of failed attempts so
 * far), or null when the schedule is exhausted or the retry would start at or
 * after the approval expiry.
 */
export function nextRetryDelayMs(
  failures: number,
  outcome: AttemptOutcome,
  nowMs: number,
  expiresAtMs: number,
  random: () => number = Math.random,
): number | null {
  if (outcome.kind !== "retry" || failures >= WEBHOOK_RETRY_SCHEDULE_MS.length) return null;
  const base = WEBHOOK_RETRY_SCHEDULE_MS[failures]!;
  const jittered = Math.round(base * (1 - WEBHOOK_JITTER + 2 * WEBHOOK_JITTER * random()));
  const delay = outcome.retryAfterMs ?? jittered;
  return nowMs + delay < expiresAtMs ? delay : null;
}

type Fetcher = (input: string, init: RequestInit) => Promise<Response>;

export type DispatchDeps = {
  fetcher?: Fetcher;
  resolver?: DnsResolver;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  random?: () => number;
  budgetMs?: number;
};

async function attemptOnce(fetcher: Fetcher, url: string, init: RequestInit, now: () => number): Promise<AttemptOutcome> {
  try {
    // "manual" never follows; a 3xx falls through classifyResponse to dead_letter.
    const response = await fetcher(url, { ...init, redirect: WEBHOOK_FETCH_REDIRECT, signal: AbortSignal.timeout(WEBHOOK_ATTEMPT_TIMEOUT_MS) });
    // Upstream bodies are discarded unread and never logged.
    await response.body?.cancel().catch(() => undefined);
    return classifyResponse(response.status, response.headers.get("retry-after"), now());
  } catch {
    return { kind: "retry" };
  }
}

type DecryptedTarget = { record: NotificationTargetRecord; url: string; secret?: string; previousSecret?: string };

async function decryptTarget(sessionSecret: string, record: NotificationTargetRecord): Promise<DecryptedTarget | null> {
  const url = await decryptTargetField(sessionSecret, record.id, "url", record.url_encrypted);
  if (!url) return null;
  const secret = record.secret_encrypted
    ? await decryptTargetField(sessionSecret, record.id, "secret", record.secret_encrypted)
    : undefined;
  const previousSecret = record.secret_prev_encrypted
    ? await decryptTargetField(sessionSecret, record.id, "secret_prev", record.secret_prev_encrypted)
    : undefined;
  if (secret === null || previousSecret === null) return null;
  return { record, url, secret, previousSecret };
}

/** Deliver one notice to one target under the SSRF guard and retry schedule. */
export async function dispatchToTarget(
  target: DecryptedTarget,
  notice: ApprovalNotice,
  deps: DispatchDeps = {},
): Promise<TargetResult> {
  const fetcher = deps.fetcher ?? ((input, init) => fetch(input, init));
  const now = deps.now ?? Date.now;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const budgetMs = deps.budgetMs ?? WAIT_UNTIL_BUDGET_MS;
  const expiresAtMs = Date.parse(notice.expires_at);
  const startedAt = now();
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= startedAt) return "expired";
  // Pre-dispatch guard (re-resolves custom hosts; pinned hosts are static).
  const resolver = deps.resolver ?? cloudflareDohResolver(fetcher);
  const guard = () => guardWebhookUrl(target.record.adapter, target.url, resolver, notice.approval_url);
  const verdict = await guard();
  if (!verdict.ok) return "rejected";
  let request;
  try {
    request = await buildWebhookRequest(target.record.adapter, verdict.url.toString(), notice, target, startedAt);
  } catch {
    return "rejected";
  }
  for (let failures = 0; ; failures += 1) {
    const outcome = await attemptOnce(fetcher, request.url, request.init, now);
    if (outcome.kind === "delivered") return "delivered";
    if (outcome.kind === "dead_letter") return "dead_letter";
    const delay = nextRetryDelayMs(failures, outcome, now(), expiresAtMs, deps.random);
    if (delay === null) return failures >= WEBHOOK_RETRY_SCHEDULE_MS.length ? "dead_letter" : "expired";
    if (now() - startedAt + delay > budgetMs) return "abandoned";
    await sleep(delay);
    // Re-resolve before every retry: DNS may have been rebound to a private
    // address since the previous attempt.
    if (!(await guard()).ok) return "rejected";
  }
}

export type ApprovalEvent = {
  operation_id: string;
  principal: string;
  device_id?: string | null;
  tool?: string | null;
  payload_hash?: string | null;
  expires_at?: string | null;
};

export type WebhookSummary = Record<TargetResult, number>;

/** Fan one approval_required event out to the principal's enabled targets. */
export async function dispatchApprovalWebhooks(
  store: ControlPlaneStore,
  sessionSecret: string | undefined,
  issuer: string,
  event: ApprovalEvent,
  deps: DispatchDeps = {},
): Promise<WebhookSummary> {
  const summary: WebhookSummary = { delivered: 0, dead_letter: 0, expired: 0, abandoned: 0, rejected: 0 };
  if (!sessionSecret) return summary;
  const notice = buildApprovalNotice(event, issuer);
  if (!notice) return summary;
  const records = await store.notifications.list(event.principal, { enabledOnly: true });
  const results = await Promise.all(records.map(async (record) => {
    const target = await decryptTarget(sessionSecret, record);
    return target ? dispatchToTarget(target, notice, deps) : ("rejected" as const);
  }));
  for (const result of results) summary[result] += 1;
  return summary;
}

/**
 * One approval notification fan-out for every call site: Web Push (when VAPID
 * is configured) and webhooks (when targets exist). Never throws and never
 * blocks the request: work is handed to `waitUntil`.
 */
export function notifyApprovalRequired(
  store: ControlPlaneStore,
  env: PushEnv & { OAUTH_ISSUER?: string },
  issuer: string | undefined,
  event: ApprovalEvent,
  waitUntil: (promise: Promise<unknown>) => void,
): void {
  if (vapidPublicKey(env)) waitUntil(sendApprovalPush(store, env, event).catch(() => undefined));
  const origin = issuer || env.OAUTH_ISSUER;
  if (env.SESSION_SECRET && origin) {
    waitUntil(dispatchApprovalWebhooks(store, env.SESSION_SECRET, origin, event).catch(() => undefined));
  }
}
