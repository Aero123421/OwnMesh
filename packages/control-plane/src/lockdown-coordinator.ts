/**
 * `<1s` global kill-switch (#375): LockdownCoordinatorDO + offline break-glass.
 *
 * The coordinator's Durable Object storage is the only authority for the
 * lockdown record (`epoch`, `active`, …), so triggering works while D1 is
 * down. A trigger:
 *  1. bumps `epoch` and sets `active` in one storage write;
 *  2. fans out `control.lockdown` + WS close 4008 to every registered
 *     DeviceRoom (plus active D1 devices when D1 answers), 6 rooms at a time;
 *  3. best effort, revokes in one D1 batch every OAuth refresh family that
 *     has a token issued before the propagation cutoff, and every owner
 *     session opened before the cutoff — if D1 is down, `revocation_pending` stays set and lifting
 *     is refused until that revocation succeeds;
 *  4. seals the record (HMAC) and appends it to the audit ledger.
 *
 * The Worker consults the record (1 s isolate cache) and refuses traffic
 * while it is active. Break-glass requests carry an Ed25519 signature by the
 * offline key whose public half is `OWNMESH_BREAK_GLASS_PUBKEY`, over
 * `"ownmesh.break-glass/v2\n<action>\n<audience>\n<nonce>\n<timestamp_ms>\n<sha256(reason)>\n<ttl_ms or empty>"`.
 * The action and TTL are bound, so a captured `lockdown` signature can never
 * `lift`, and an indefinite lockdown can never be shortened to a TTL;
 * the audience binds the deployment; a ±5 min window and a stored nonce stop
 * replay. An unset public key rejects every break-glass request.
 */
import { appendAuditLedger } from "./audit-ledger.ts";
import type { SqlDatabase } from "./store.ts";
import { internalDoHeaders, json, sha256Hex, stableStringify, verifyEd25519Hex } from "./util.ts";

export type LockdownRecord = {
  epoch: number;
  active: boolean;
  reason: string | null;
  triggered_by: string | null;
  triggered_at_ms: number | null;
  expires_at_ms: number | null;
  lifted_at_ms: number | null;
  revocation_pending: boolean;
  seal: string | null;
};

export const EMPTY_LOCKDOWN: LockdownRecord = {
  epoch: 0, active: false, reason: null, triggered_by: null, triggered_at_ms: null,
  expires_at_ms: null, lifted_at_ms: null, revocation_pending: false, seal: null,
};

export const LOCKDOWN_GATE_CACHE_MS = 1_000;

export function lockdownCutoffMs(triggeredAt: number): number {
  return triggeredAt + LOCKDOWN_GATE_CACHE_MS + 1_000;
}

/** A TTL only ends a lockdown whose pre-trigger credentials D1 has already revoked. */
export function lockdownActive(record: LockdownRecord, nowMs = Date.now()): boolean {
  return record.active && (record.expires_at_ms === null || nowMs < record.expires_at_ms || record.revocation_pending);
}

// ---------------------------------------------------------------------------
// Break-glass
// ---------------------------------------------------------------------------

export type BreakGlassAction = "lockdown" | "lift";
export type BreakGlassProof = { nonce: string; timestamp_ms: number; signature: string };
export const BREAK_GLASS_WINDOW_MS = 5 * 60_000;
export const LOCKDOWN_TTL_MIN_MS = 60_000;
export const LOCKDOWN_TTL_MAX_MS = 30 * 86_400_000;

/** `ttl_ms` is absent (indefinite) or an integer in [1 min, 30 days]. */
export function validLockdownTtl(ttl: unknown): ttl is number | undefined {
  return ttl === undefined || (Number.isSafeInteger(ttl) && (ttl as number) >= LOCKDOWN_TTL_MIN_MS && (ttl as number) <= LOCKDOWN_TTL_MAX_MS);
}

export async function breakGlassMessage(
  action: BreakGlassAction,
  audience: string,
  nonce: string,
  timestampMs: number,
  reason: string,
  ttlMs?: number,
): Promise<string> {
  const ttl = ttlMs === undefined ? "" : String(ttlMs);
  return ["ownmesh.break-glass/v2", action, audience, nonce, String(timestampMs), await sha256Hex(reason), ttl].join("\n");
}

export type BreakGlassVerdict = { ok: true } | { ok: false; error: string; status: number };

/** Stateless checks (key configured, TTL, shape, window, signature over the exact TTL). Replay is checked by the DO. */
export async function verifyBreakGlassSignature(
  publicKeyHex: string | undefined,
  action: BreakGlassAction,
  audience: string,
  proof: unknown,
  reason: string,
  ttlMs: unknown,
  nowMs = Date.now(),
): Promise<BreakGlassVerdict> {
  if (!validLockdownTtl(ttlMs)) return { ok: false, error: "invalid_ttl", status: 400 };
  if (!publicKeyHex || !/^[0-9a-fA-F]{64}$/.test(publicKeyHex.trim())) {
    return { ok: false, error: "break_glass_not_configured", status: 403 };
  }
  const p = proof as Partial<BreakGlassProof> | null;
  if (!p || typeof p !== "object" || typeof p.nonce !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(p.nonce)
    || !Number.isSafeInteger(p.timestamp_ms) || typeof p.signature !== "string" || !/^[0-9a-fA-F]{128}$/.test(p.signature)) {
    return { ok: false, error: "invalid_break_glass", status: 400 };
  }
  if (Math.abs(nowMs - (p.timestamp_ms as number)) > BREAK_GLASS_WINDOW_MS) {
    return { ok: false, error: "break_glass_expired", status: 401 };
  }
  const message = await breakGlassMessage(action, audience, p.nonce, p.timestamp_ms as number, reason, ttlMs);
  if (!(await verifyEd25519Hex(publicKeyHex.trim().toLowerCase(), message, p.signature.toLowerCase()))) {
    return { ok: false, error: "break_glass_signature", status: 401 };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------
// D1 revocation (best effort on trigger, required before lift)
// ---------------------------------------------------------------------------

/** Revoke every refresh family with a token issued before `cutoffMs`, and older owner sessions. */
export async function revokeIssuedBefore(db: SqlDatabase, cutoffMs: number, record: LockdownRecord): Promise<void> {
  if (!db.batch) throw new Error("revocation_requires_batch");
  const cutoff = new Date(cutoffMs).toISOString();
  const now = new Date().toISOString();
  await db.batch([
    db.prepare(
      `INSERT OR IGNORE INTO revoked_refresh_families (refresh_family, detected_at)
       SELECT DISTINCT refresh_family, ? FROM oauth_tokens WHERE created_at < ?`,
    ).bind(now, cutoff),
    db.prepare(
      `UPDATE oauth_tokens SET revoked = 1 WHERE revoked = 0
       AND refresh_family IN (SELECT DISTINCT refresh_family FROM oauth_tokens WHERE created_at < ?)`,
    ).bind(cutoff),
    db.prepare(`UPDATE owner_sessions SET revoked_at = ? WHERE revoked_at IS NULL AND created_at < ?`).bind(now, cutoff),
    // Lift repeats the token/session sweep for the propagation window. The
    // principal epoch advances only once per recorded lockdown epoch.
    db.prepare(
      `UPDATE principals SET revocation_epoch = revocation_epoch + 1, revocation_reason = 'lockdown'
       WHERE revocation_epoch >= 1 AND COALESCE((SELECT epoch FROM lockdown_state WHERE id = 1), 0) < ?`,
    ).bind(record.epoch),
    db.prepare(
      `INSERT INTO lockdown_state (id, epoch, active, reason, triggered_by, triggered_at_ms, expires_at_ms)
       VALUES (1, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET epoch = excluded.epoch, active = excluded.active, reason = excluded.reason,
         triggered_by = excluded.triggered_by, triggered_at_ms = excluded.triggered_at_ms, expires_at_ms = excluded.expires_at_ms
       WHERE excluded.epoch >= lockdown_state.epoch`,
    ).bind(record.epoch, record.active ? 1 : 0, record.reason, record.triggered_by, record.triggered_at_ms, record.expires_at_ms),
  ]);
}

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

export type CoordinatorEnv = {
  SESSION_SECRET?: string;
  OWNMESH_BREAK_GLASS_PUBKEY?: string;
  DEVICE_ROOM?: DurableObjectNamespace;
  AUDIT_LEDGER?: DurableObjectNamespace;
  DB?: unknown;
};

const RECORD_KEY = "lockdown";
const ROOM_PREFIX = "room:";
const NONCE_PREFIX = "bg:";
export const FANOUT_CONCURRENCY = 6;
const ROOM_TTL_MS = 30 * 24 * 60 * 60_000;
const ID = /^[A-Za-z0-9_-]{1,128}$/;

type ControlBody = {
  actor?: unknown;
  audience?: unknown;
  reason?: unknown;
  ttl_ms?: unknown;
  break_glass?: unknown;
  device_id?: unknown;
};

async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function deleteChunked(storage: DurableObjectStorage, keys: string[]): Promise<void> {
  for (let offset = 0; offset < keys.length; offset += 128) {
    await storage.delete(keys.slice(offset, offset + 128));
  }
}

export class LockdownCoordinatorDO {
  private readonly state: DurableObjectState;
  private readonly env: CoordinatorEnv;
  private chain: Promise<unknown> = Promise.resolve();

  constructor(state: DurableObjectState, env: CoordinatorEnv) {
    this.state = state;
    this.env = env;
  }

  private async record(): Promise<LockdownRecord> {
    return { ...EMPTY_LOCKDOWN, ...((await this.state.storage.get<LockdownRecord>(RECORD_KEY)) ?? {}) };
  }

  private db(): SqlDatabase | null {
    const db = this.env.DB as SqlDatabase | undefined;
    return db && typeof db.prepare === "function" && typeof db.batch === "function" ? db : null;
  }

  /** Verify a break-glass proof and burn its nonce (after the signature checks out). */
  private async breakGlass(action: BreakGlassAction, body: ControlBody, reason: string, ttlMs: number | undefined): Promise<BreakGlassVerdict> {
    const audience = typeof body.audience === "string" ? body.audience : "";
    const now = Date.now();
    const verdict = await verifyBreakGlassSignature(this.env.OWNMESH_BREAK_GLASS_PUBKEY, action, audience, body.break_glass, reason, ttlMs, now);
    if (!verdict.ok) return verdict;
    const nonceKey = NONCE_PREFIX + (body.break_glass as BreakGlassProof).nonce;
    const seen = await this.state.storage.list<number>({ prefix: NONCE_PREFIX });
    const expired = [...seen].filter(([, exp]) => exp <= now).map(([key]) => key);
    await deleteChunked(this.state.storage, expired);
    if (seen.has(nonceKey) && (seen.get(nonceKey) as number) > now) return { ok: false, error: "break_glass_replay", status: 409 };
    await this.state.storage.put(nonceKey, now + 2 * BREAK_GLASS_WINDOW_MS);
    return { ok: true };
  }

  private async authorize(
    action: BreakGlassAction,
    body: ControlBody,
    reason: string,
    ttlMs: number | undefined,
  ): Promise<{ actor: string } | Response> {
    if (body.actor === "owner") return { actor: "owner" };
    if (body.actor !== "break_glass") return json({ error: "invalid_actor" }, { status: 400 });
    const verdict = await this.breakGlass(action, body, reason, ttlMs);
    return verdict.ok ? { actor: "break_glass" } : json({ error: verdict.error }, { status: verdict.status });
  }

  private async rooms(): Promise<string[]> {
    const now = Date.now();
    const listed = await this.state.storage.list<number>({ prefix: ROOM_PREFIX });
    const stale = [...listed].filter(([, at]) => now - at > ROOM_TTL_MS).map(([key]) => key);
    await deleteChunked(this.state.storage, stale);
    for (const key of stale) listed.delete(key);
    const ids = new Set([...listed.keys()].map((key) => key.slice(ROOM_PREFIX.length)));
    const db = this.db();
    if (db) {
      try {
        const active = await db.prepare(`SELECT id FROM devices WHERE revoked = 0 AND status = 'active'`).all<{ id: string }>();
        for (const row of active.results) if (ID.test(row.id)) ids.add(row.id);
      } catch {
        /* D1 down: the DO registry alone still covers every room that accepted a socket */
      }
    }
    return [...ids].sort();
  }

  private async fanOut(epoch: number): Promise<{ notified: number; failed: number; sockets_closed: number }> {
    const ids = await this.rooms();
    let notified = 0;
    let failed = 0;
    let socketsClosed = 0;
    if (!this.env.DEVICE_ROOM || !this.env.SESSION_SECRET) return { notified, failed: ids.length, sockets_closed: 0 };
    const ns = this.env.DEVICE_ROOM;
    const secret = this.env.SESSION_SECRET;
    const body = JSON.stringify({ epoch });
    const bodySha = await sha256Hex(body);
    for (let i = 0; i < ids.length; i += FANOUT_CONCURRENCY) {
      const results = await Promise.all(ids.slice(i, i + FANOUT_CONCURRENCY).map(async (deviceId) => {
        try {
          const headers = await internalDoHeaders(secret, {
            op: "lockdown", device_id: deviceId, principal_id: "lockdown", tenant_id: "lockdown",
            method: "POST", path: "/lockdown", body_sha256: bodySha,
          });
          const res = await ns.get(ns.idFromName(deviceId)).fetch(new Request(
            `https://device-room/lockdown?device_id=${encodeURIComponent(deviceId)}`, { method: "POST", headers, body },
          ));
          if (!res.ok) return null;
          return ((await res.json()) as { sockets_closed?: number }).sockets_closed ?? 0;
        } catch {
          return null;
        }
      }));
      for (const closed of results) {
        if (closed === null) failed += 1;
        else {
          notified += 1;
          socketsClosed += closed;
        }
      }
    }
    return { notified, failed, sockets_closed: socketsClosed };
  }

  private async tryRevoke(record: LockdownRecord): Promise<boolean> {
    const db = this.db();
    if (!db || record.triggered_at_ms === null) return false;
    try {
      const cutoff = lockdownCutoffMs(record.triggered_at_ms);
      // Wait out cached inactive state before sweeping, including when a TTL
      // can lift lockdown without a later operator request.
      const remainingMs = cutoff - Date.now();
      if (remainingMs > 0) await new Promise<void>((resolve) => setTimeout(resolve, remainingMs));
      await revokeIssuedBefore(db, cutoff, record);
      return true;
    } catch {
      return false;
    }
  }

  private async seal(record: LockdownRecord): Promise<LockdownRecord> {
    if (!this.env.SESSION_SECRET) return record;
    const { seal: _drop, ...body } = record;
    void _drop;
    return { ...record, seal: await hmacHex(this.env.SESSION_SECRET, "ownmesh.lockdown-seal/v2\n" + stableStringify(body)) };
  }

  private async trigger(body: ControlBody): Promise<Response> {
    const reason = typeof body.reason === "string" ? body.reason.slice(0, 256) : "";
    const ttl = body.ttl_ms;
    // Validated before authorization, so a malformed TTL never burns a break-glass nonce.
    if (!validLockdownTtl(ttl)) return json({ error: "invalid_ttl" }, { status: 400 });
    const auth = await this.authorize("lockdown", body, reason, ttl);
    if (auth instanceof Response) return auth;
    const now = Date.now();
    const prior = await this.record();
    let record: LockdownRecord = {
      epoch: prior.epoch + 1, active: true, reason: reason || null, triggered_by: auth.actor, triggered_at_ms: now,
      expires_at_ms: ttl === undefined ? null : now + ttl, lifted_at_ms: null, revocation_pending: true, seal: null,
    };
    // Authority first: the Worker gate sees `active` before any fan-out completes.
    await this.state.storage.put(RECORD_KEY, record);
    const fanout = await this.fanOut(record.epoch);
    const revoked = await this.tryRevoke(record);
    record = await this.seal({ ...record, revocation_pending: !revoked });
    const latest = await this.record();
    if (latest.epoch !== record.epoch || !latest.active) return json({ error: "lockdown_epoch_changed" }, { status: 409 });
    await this.state.storage.put(RECORD_KEY, record);
    const detail = { epoch: record.epoch, rooms_notified: fanout.notified, rooms_failed: fanout.failed, d1_revoked: revoked };
    await appendAuditLedger(this.env, { kind: "lockdown.triggered", actor: auth.actor, subject: "global", detail });
    return json({ ok: true, lockdown: record, fanout, d1_revoked: revoked });
  }

  private async lift(body: ControlBody): Promise<Response> {
    const auth = await this.authorize("lift", body, "", undefined);
    if (auth instanceof Response) return auth;
    const record = await this.record();
    if (!record.active) return json({ ok: true, lockdown: record, already_lifted: true });
    if (!(await this.tryRevoke(record))) {
      await this.state.storage.put(RECORD_KEY, { ...record, revocation_pending: true });
      return json({ error: "revocation_pending", detail: "D1 must revoke pre-lockdown credentials before lift" }, { status: 409 });
    }
    const latest = await this.record();
    if (latest.epoch !== record.epoch || !latest.active) return json({ error: "lockdown_epoch_changed" }, { status: 409 });
    const lifted = await this.seal({ ...record, active: false, revocation_pending: false, lifted_at_ms: Date.now() });
    await this.state.storage.put(RECORD_KEY, lifted);
    await this.db()?.prepare(`UPDATE lockdown_state SET active = 0 WHERE id = 1 AND epoch = ?`).bind(lifted.epoch).run().catch(() => undefined);
    await appendAuditLedger(this.env, { kind: "lockdown.lifted", actor: auth.actor, subject: "global", detail: { epoch: lifted.epoch } });
    return json({ ok: true, lockdown: lifted });
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/state") return json({ lockdown: await this.record() }, { noStore: true });
    if (request.method !== "POST") return json({ error: "not_found" }, { status: 404 });
    const body = (await request.json().catch(() => null)) as ControlBody | null;
    if (!body || typeof body !== "object") return json({ error: "bad_json" }, { status: 400 });
    if (url.pathname === "/register") {
      if (typeof body.device_id !== "string" || !ID.test(body.device_id)) return json({ error: "invalid_device_id" }, { status: 400 });
      await this.state.storage.put(ROOM_PREFIX + body.device_id, Date.now());
      return json({ ok: true });
    }
    if (url.pathname === "/trigger" || url.pathname === "/lift") {
      const mutate = () => url.pathname === "/trigger" ? this.trigger(body) : this.lift(body);
      const result = this.chain.then(mutate);
      this.chain = result.catch(() => undefined);
      return result;
    }
    return json({ error: "not_found" }, { status: 404 });
  }
}
