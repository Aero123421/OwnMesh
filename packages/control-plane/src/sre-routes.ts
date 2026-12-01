/**
 * Worker-side SRE/DR surface (#374, #375): admin routes, the lockdown gate,
 * and DeviceRoom registration with the lockdown coordinator.
 *
 * Routes (all `no-store`):
 * - `GET  /v2/admin/lockdown`       owner session or `ownmesh.admin` bearer
 * - `POST /v2/admin/lockdown`       owner fresh passkey, or break-glass body
 * - `POST /v2/admin/lockdown/lift`  owner fresh passkey on a session opened
 *                                   after the trigger, or break-glass body
 * - `GET  /v2/admin/audit/export`   owner session or `ownmesh.admin` bearer
 * - `GET  /v2/admin/metrics`        owner session or `ownmesh.admin` bearer
 * - `POST /v1/devices/:id/contain` and `/wipe-ack` (device-containment.ts)
 *
 * A break-glass request never touches the store or D1: it is verified and
 * replay-checked inside the coordinator Durable Object.
 */
import { auditLedgerScope } from "./audit-ledger.ts";
import { adminMetrics } from "./admin-metrics.ts";
import { routeContainment, type ContainmentEnv } from "./device-containment.ts";
import { LOCKDOWN_GATE_CACHE_MS, lockdownActive, lockdownCutoffMs, verifyBreakGlassSignature, type LockdownRecord } from "./lockdown-coordinator.ts";
import { ownerSessionFromRequest } from "./owner-session.ts";
import { adminAuthError, authenticateAdmin, sessionPostdates, type AdminActor, type AdminAuthOptions } from "./sre-auth.ts";
import type { ControlPlaneStore } from "./store.ts";
import { json, readRequestJsonLimited } from "./util.ts";

export type SreEnv = ContainmentEnv & {
  LOCKDOWN_COORDINATOR?: DurableObjectNamespace;
  AUDIT_LEDGER?: DurableObjectNamespace;
  /** Hex Ed25519 public key of the offline break-glass key (optional; unset rejects break-glass). */
  OWNMESH_BREAK_GLASS_PUBKEY?: string;
  /** Daily D1 rows-written allowance for the quota tiers (default 100000). */
  OWNMESH_D1_DAILY_WRITE_ROWS?: string;
  OWNMESH_DEGRADED_MODE?: string;
  /** Optional R2 bucket for sealed audit exports (never required). */
  AUDIT_ARCHIVE?: { put(key: string, value: string, options?: unknown): Promise<unknown> };
};

export { LOCKDOWN_GATE_CACHE_MS };
const gateCache = new WeakMap<object, { at: number; record: LockdownRecord }>();
const inFlightLockdownState = new WeakMap<object, Promise<LockdownRecord>>();
const LOCKDOWN = "/v2/admin/lockdown";
const LOCKDOWN_LIFT = "/v2/admin/lockdown/lift";
const ADMIN_PATHS = new Set([LOCKDOWN, LOCKDOWN_LIFT, "/v2/admin/audit/export", "/v2/admin/metrics"]);
const CONTAINMENT_PATH = /^\/v1\/devices\/[A-Za-z0-9_-]{1,128}\/(contain|wipe-ack)$/;

export function isSrePath(path: string): boolean {
  return ADMIN_PATHS.has(path) || CONTAINMENT_PATH.test(path);
}

export function isLockdownMutation(path: string, method: string): boolean {
  return method === "POST" && (path === LOCKDOWN || path === LOCKDOWN_LIFT);
}

function recoveryCutoff(record: LockdownRecord): number {
  return record.triggered_at_ms === null ? Number.MAX_SAFE_INTEGER : lockdownCutoffMs(record.triggered_at_ms);
}

function coordinator(env: SreEnv): DurableObjectStub | null {
  const ns = env.LOCKDOWN_COORDINATOR;
  return ns ? ns.get(ns.idFromName("global")) : null;
}

/**
 * Current lockdown record (cached ≤ 1 s per isolate), or null when the
 * coordinator is not bound. Throws whenever a coordinator read fails: a stale
 * `active: false` must never outlive its cache window.
 */
export async function lockdownState(env: SreEnv, opts: { fresh?: boolean } = {}): Promise<LockdownRecord | null> {
  const ns = env.LOCKDOWN_COORDINATOR;
  if (!ns) return null;
  const cached = gateCache.get(ns);
  const now = Date.now();
  if (!opts.fresh && cached && now - cached.at < LOCKDOWN_GATE_CACHE_MS) return cached.record;
  const pending = inFlightLockdownState.get(ns);
  if (pending) return pending;

  const read = Promise.resolve().then(async () => {
    const res = await ns.get(ns.idFromName("global")).fetch(new Request("https://lockdown/state"));
    if (!res.ok) throw new Error(`lockdown_state_${res.status}`);
    const { lockdown } = await res.json<{ lockdown: LockdownRecord }>();
    if (!lockdown || typeof lockdown.active !== "boolean" || typeof lockdown.revocation_pending !== "boolean" ||
        !Number.isSafeInteger(lockdown.epoch) ||
        !(lockdown.expires_at_ms === null || Number.isSafeInteger(lockdown.expires_at_ms)) ||
        !(lockdown.triggered_at_ms === null || Number.isSafeInteger(lockdown.triggered_at_ms))) {
      throw new Error("invalid_lockdown_state");
    }
    return lockdown;
  });
  inFlightLockdownState.set(ns, read);
  try {
    const record = await read;
    if (inFlightLockdownState.get(ns) === read) gateCache.set(ns, { at: now, record });
    return record;
  } catch (error) {
    if (inFlightLockdownState.get(ns) === read) gateCache.delete(ns);
    throw error;
  } finally {
    if (inFlightLockdownState.get(ns) === read) inFlightLockdownState.delete(ns);
  }
}

const stateUnavailable = () => json({ error: "lockdown_state_unavailable" }, { status: 503, noStore: true, headers: { "retry-after": "5" } });
const sessionPredates = () => adminAuthError(403, { error: "session_predates_lockdown", next_action: "sign_in_again_with_passkey" });

/** Routes that stay reachable during lockdown: sign in, step up, revoke sessions, manage lockdown. */
const GATE_EXEMPT = new Set([
  "/login", "/logout", "/recover", "/auth/passkey/options", "/auth/passkey/verify",
  "/auth/passkey/manage/step-up/options", "/auth/passkey/manage/step-up/verify", "/auth/sessions/revoke-all",
]);
/** Exempt routes that act on an existing session: during lockdown it must postdate the trigger. */
const SESSION_BOUND_EXEMPT = new Set([
  "/auth/passkey/manage/step-up/options", "/auth/passkey/manage/step-up/verify", "/auth/sessions/revoke-all",
]);

/**
 * 503 `lockdown_active` for everything but the exempt routes; fail closed when
 * unknown. Session-bound exempt routes refuse a session opened before the trigger.
 */
export async function lockdownGate(
  request: Request,
  env: SreEnv,
  url: URL,
  issuer: string,
  lazyStore: () => ControlPlaneStore,
): Promise<Response | null> {
  const path = url.pathname;
  const exempt = GATE_EXEMPT.has(path) || path.startsWith("/v2/admin/");
  if (!env.LOCKDOWN_COORDINATOR || (exempt && !SESSION_BOUND_EXEMPT.has(path))) return null;
  let record: LockdownRecord | null;
  try {
    record = await lockdownState(env);
  } catch {
    return stateUnavailable();
  }
  if (!record || !lockdownActive(record)) return null;
  if (!exempt) return json({ error: "lockdown_active", epoch: record.epoch }, { status: 503, noStore: true, headers: { "retry-after": "60" } });
  try {
    const store = lazyStore();
    const session = await ownerSessionFromRequest(request, store, env, issuer);
    if (!session) return json({ error: "unauthorized" }, { status: 401, noStore: true });
    const postdates = await sessionPostdates(store, session.sessionId, recoveryCutoff(record));
    return postdates ? null : sessionPredates();
  } catch {
    return json({ error: "storage_unavailable" }, { status: 503, noStore: true });
  }
}

/** Durable room registration before a socket is accepted, so fan-out can reach it. */
export async function registerLockdownRoom(env: SreEnv, deviceId: string): Promise<boolean> {
  const stub = coordinator(env);
  if (!stub) return true;
  try {
    const res = await stub.fetch(new Request("https://lockdown/register", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ device_id: deviceId }),
    }));
    return res.ok;
  } catch {
    return false;
  }
}

async function forward(env: SreEnv, path: "/trigger" | "/lift", body: Record<string, unknown>): Promise<Response> {
  const stub = coordinator(env);
  if (!stub) return json({ error: "lockdown_coordinator_unbound" }, { status: 503, noStore: true });
  let res: Response;
  try {
    res = await stub.fetch(new Request(`https://lockdown${path}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    }));
  } catch {
    return json({ error: "lockdown_coordinator_unavailable" }, { status: 503, noStore: true });
  } finally {
    if (env.LOCKDOWN_COORDINATOR) {
      gateCache.delete(env.LOCKDOWN_COORDINATOR);
      inFlightLockdownState.delete(env.LOCKDOWN_COORDINATOR);
    }
  }
  return new Response(res.body, { status: res.status, headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

async function handleLockdownPost(
  request: Request,
  env: SreEnv,
  issuer: string,
  lazyStore: () => ControlPlaneStore,
  lift: boolean,
  limitEmergency: () => Promise<Response | null>,
): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = await readRequestJsonLimited<Record<string, unknown>>(request, 4096);
  } catch {
    return await limitEmergency() ?? json({ error: "invalid_request" }, { status: 400, noStore: true });
  }
  const passthrough = lift ? {} : { reason: body.reason, ttl_ms: body.ttl_ms };
  if (body.break_glass !== undefined) {
    // Stateless pre-check here, so unsigned noise never reaches the global DO; the DO re-verifies and burns the nonce.
    const audience = new URL(issuer).origin;
    const reason = !lift && typeof body.reason === "string" ? body.reason.slice(0, 256) : "";
    const ttl = lift ? undefined : body.ttl_ms;
    const verdict = await verifyBreakGlassSignature(env.OWNMESH_BREAK_GLASS_PUBKEY, lift ? "lift" : "lockdown", audience, body.break_glass, reason, ttl);
    if (!verdict.ok) return await limitEmergency() ?? json({ error: verdict.error }, { status: verdict.status, noStore: true });
    return forward(env, lift ? "/lift" : "/trigger", {
      ...passthrough, actor: "break_glass", audience: new URL(issuer).origin, break_glass: body.break_glass,
    });
  }
  const limited = await limitEmergency();
  if (limited) return limited;
  const auth = await currentAdminAuth(env);
  const store = lazyStore();
  const actor = await authenticateAdmin(request, store, env, issuer, { ...auth, mutating: true, ownerOnly: true });
  if (actor instanceof Response) return actor;
  if (lift && actor.kind === "owner") {
    // A session that predates the lockdown is exactly what lockdown revokes.
    let record: LockdownRecord | null;
    try {
      record = await lockdownState(env, { fresh: true });
    } catch {
      return stateUnavailable();
    }
    if (record?.triggered_at_ms && !(await sessionPostdates(store, actor.session_id, recoveryCutoff(record)))) return sessionPredates();
  }
  return forward(env, lift ? "/lift" : "/trigger", { ...passthrough, actor: "owner" });
}

async function readAuthorized(
  request: Request,
  env: SreEnv,
  issuer: string,
  lazyStore: () => ControlPlaneStore,
  auth: AdminAuthOptions,
): Promise<{ store: ControlPlaneStore; actor: AdminActor } | Response> {
  const store = lazyStore();
  const actor = await authenticateAdmin(request, store, env, issuer, auth);
  return actor instanceof Response ? actor : { store, actor };
}

async function currentAdminAuth(env: SreEnv): Promise<AdminAuthOptions> {
  try {
    const record = await lockdownState(env);
    return record && lockdownActive(record) ? { notBeforeMs: recoveryCutoff(record) } : {};
  } catch {
    return { notBeforeMs: Number.MAX_SAFE_INTEGER };
  }
}

/** SRE routes; null for every other path. `lazyStore` is only called on store-backed paths. */
export async function routeSre(
  request: Request,
  env: SreEnv,
  url: URL,
  issuer: string,
  lazyStore: () => ControlPlaneStore,
  limitEmergency: () => Promise<Response | null>,
): Promise<Response | null> {
  const path = url.pathname;
  if (!isSrePath(path)) return null;
  if (isLockdownMutation(path, request.method)) {
    return handleLockdownPost(request, env, issuer, lazyStore, path === LOCKDOWN_LIFT, limitEmergency);
  }
  const auth = await currentAdminAuth(env);
  if (CONTAINMENT_PATH.test(path)) return routeContainment(request, env, lazyStore(), issuer, url, auth);
  if (request.method !== "GET") return json({ error: "method_not_allowed" }, { status: 405, noStore: true });
  if (path === "/v2/admin/lockdown") {
    const authorized = await readAuthorized(request, env, issuer, lazyStore, auth);
    if (authorized instanceof Response) return authorized;
    const record = await lockdownState(env, { fresh: true }).catch(() => undefined);
    if (record === undefined) return stateUnavailable();
    return json({ bound: record !== null, active: record ? lockdownActive(record) : false, lockdown: record }, { noStore: true });
  }
  if (path === "/v2/admin/audit/export") {
    const authorized = await readAuthorized(request, env, issuer, lazyStore, auth);
    if (authorized instanceof Response) return authorized;
    if (!env.AUDIT_LEDGER) return json({ error: "audit_ledger_unbound" }, { status: 503, noStore: true });
    const requestedScope = url.searchParams.get("scope") ?? "tenant";
    if (requestedScope !== "tenant" && requestedScope !== "deployment") {
      return json({ error: "invalid_scope" }, { status: 400, noStore: true });
    }
    if (requestedScope === "deployment" && authorized.actor.kind !== "owner") {
      return adminAuthError(403, { error: "owner_required" });
    }
    const scope = auditLedgerScope(requestedScope === "tenant" ? authorized.actor.tenant_id : undefined);
    const target = new URL("https://audit-ledger/export");
    target.searchParams.set("scope", scope);
    const from = url.searchParams.get("from_seq");
    if (from !== null) {
      if (!/^[0-9]{1,15}$/.test(from)) return json({ error: "invalid_from_seq" }, { status: 400, noStore: true });
      target.searchParams.set("from_seq", from);
    }
    return env.AUDIT_LEDGER.get(env.AUDIT_LEDGER.idFromName(scope)).fetch(new Request(target));
  }
  if (path === "/v2/admin/metrics") {
    const authorized = await readAuthorized(request, env, issuer, lazyStore, auth);
    if (authorized instanceof Response) return authorized;
    return json(await adminMetrics(env, authorized.store, () => lockdownState(env)), { noStore: true });
  }
  return json({ error: "not_found" }, { status: 404, noStore: true });
}
