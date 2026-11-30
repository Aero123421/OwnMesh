/**
 * Stolen-device atomic containment and remote wipe (#374).
 *
 * `POST /v1/devices/:id/contain` (owner + fresh passkey, or `ownmesh.admin`
 * bearer; body `{ mode: "revoke" | "wipe", reason? }`):
 *  1. one D1 `batch()` (all-or-nothing) revokes the device, its agent
 *     credentials, its device-bound grants (`resource` = device id or
 *     `device:<id>`), the OAuth refresh families bound to it at enrollment
 *     (tokens revoked + families recorded as revoked), and upserts the
 *     HMAC-signed `device_containment` tombstone;
 *  2. synchronously calls the DeviceRoom `/contain` RPC, which sends a signed
 *     `control.wipe` / `control.revoke` frame and closes sockets with 4403.
 *  Retrying is safe: an existing tombstone of the same (or stronger) mode is
 *  reused, and the room RPC is idempotent. If D1 committed but the room could
 *  not be reached, the answer is 202 with `next_action: "retry_contain"`.
 *
 * `POST /v1/devices/:id/wipe-ack`: the contained device acknowledges a wipe
 * with an Ed25519 signature (its enrolled key) over the canonical ack that
 * quotes the tombstone signature; `wipe_acked_at_ms` is recorded once.
 *
 * A contained device that reconnects with one of its own agent credentials
 * receives 410 Gone with its tombstone; anyone else gets the plain 403.
 */
import { appendAuditLedger } from "./audit-ledger.ts";
import { authenticateAdmin, type AdminAuthOptions } from "./sre-auth.ts";
import type { ControlPlaneStore, SqlDatabase } from "./store.ts";
import { isContainmentMode, signTombstone, wipeAckMessage, type ContainmentMode, type Tombstone } from "./tombstone.ts";
import {
  internalDoHeaders,
  json,
  nowIso,
  randomId,
  readRequestJsonLimited,
  sha256Hex,
  verifyEd25519Hex,
} from "./util.ts";

export type ContainmentEnv = {
  DB?: unknown;
  DEVICE_ROOM?: DurableObjectNamespace;
  AUDIT_LEDGER?: DurableObjectNamespace;
  SESSION_SECRET?: string;
  OWNER_TOKEN_HASH?: string;
  WEBAUTHN_RP_ID?: string;
};

type ContainmentRow = {
  device_id: string;
  tenant_id: string;
  mode: ContainmentMode;
  contained_at_ms: number;
  tombstone_sig: string;
  wipe_acked_at_ms: number | null;
};

const WIPE_ACK_FUTURE_SKEW_MS = 5 * 60_000;

function sqlDb(env: ContainmentEnv): SqlDatabase | null {
  const db = env.DB as SqlDatabase | undefined;
  return db && typeof db.prepare === "function" ? db : null;
}

function tombstoneOf(row: ContainmentRow): Tombstone {
  return { v: 2, device_id: row.device_id, tenant_id: row.tenant_id, mode: row.mode, contained_at_ms: Number(row.contained_at_ms), sig: row.tombstone_sig };
}

async function containmentRow(db: SqlDatabase, deviceId: string): Promise<ContainmentRow | null> {
  return db.prepare(
    `SELECT device_id, tenant_id, mode, contained_at_ms, tombstone_sig, wipe_acked_at_ms FROM device_containment WHERE device_id = ?`,
  ).bind(deviceId).first<ContainmentRow>();
}

/**
 * 410 Gone + signed tombstone for a contained device's own agent reconnect,
 * else null. Only a bearer whose hash matches one of this device's credential
 * rows (revoked ones included) learns the containment metadata.
 */
export async function containedWsResponse(env: ContainmentEnv, deviceId: string, role: string, token: string): Promise<Response | null> {
  const db = sqlDb(env);
  if (!db || role !== "agent" || !token) return null;
  const owned = await db.prepare(`SELECT 1 AS ok FROM device_credentials WHERE credential_hash = ? AND device_id = ?`)
    .bind(await sha256Hex(token), deviceId).first<{ ok: number }>();
  if (!owned) return null;
  const row = await containmentRow(db, deviceId);
  return row ? json({ error: "device_contained", tombstone: tombstoneOf(row) }, { status: 410, noStore: true }) : null;
}

function changes(result: unknown): number {
  const n = (result as { meta?: { changes?: unknown } } | null)?.meta?.changes;
  return typeof n === "number" && Number.isFinite(n) ? n : 0;
}

/** The single atomic revocation + tombstone batch. */
async function commitContainment(db: SqlDatabase, tombstone: Tombstone, reason: string | null): Promise<Record<string, number>> {
  if (!db.batch) throw new Error("containment_requires_batch");
  const { device_id: id, tenant_id: tenant } = tombstone;
  const now = nowIso();
  const results = await db.batch([
    db.prepare(`UPDATE devices SET revoked = 1, status = 'revoked' WHERE id = ? AND tenant_id = ?`).bind(id, tenant),
    db.prepare(`UPDATE device_credentials SET revoked = 1 WHERE device_id = ? AND revoked = 0`).bind(id),
    db.prepare(`DELETE FROM grants WHERE tenant_id = ? AND (resource = ? OR resource = ?)`).bind(tenant, id, `device:${id}`),
    db.prepare(
      `INSERT OR IGNORE INTO revoked_refresh_families (refresh_family, detected_at)
       SELECT refresh_family, ? FROM device_token_bindings WHERE device_id = ?`,
    ).bind(now, id),
    db.prepare(
      `UPDATE oauth_tokens SET revoked = 1
       WHERE revoked = 0 AND refresh_family IN (SELECT refresh_family FROM device_token_bindings WHERE device_id = ?)`,
    ).bind(id),
    db.prepare(
      `INSERT INTO device_containment (device_id, tenant_id, mode, contained_at_ms, tombstone_sig, wipe_acked_at_ms, reason)
       VALUES (?, ?, ?, ?, ?, NULL, ?)
       ON CONFLICT(device_id) DO UPDATE SET mode = excluded.mode, contained_at_ms = excluded.contained_at_ms,
         tombstone_sig = excluded.tombstone_sig, reason = excluded.reason`,
    ).bind(id, tenant, tombstone.mode, tombstone.contained_at_ms, tombstone.sig, reason),
  ]);
  return {
    devices: changes(results[0]),
    device_credentials: changes(results[1]),
    grants: changes(results[2]),
    oauth_tokens: changes(results[4]),
  };
}

/** Synchronous DeviceRoom RPC: signed control frame + 4403 close. */
async function containRoom(
  env: ContainmentEnv,
  device: { id: string; tenant_id: string; principal_id: string },
  tombstone: Tombstone,
  reason: string | null,
): Promise<{ delivered: boolean; sockets_closed?: number }> {
  if (!env.DEVICE_ROOM || !env.SESSION_SECRET) return { delivered: false };
  const body = JSON.stringify({ mode: tombstone.mode, tombstone, ...(reason ? { reason } : {}) });
  try {
    const headers = await internalDoHeaders(env.SESSION_SECRET, {
      op: "contain", device_id: device.id, principal_id: device.principal_id, tenant_id: device.tenant_id,
      method: "POST", path: "/contain", body_sha256: await sha256Hex(body),
    });
    const stub = env.DEVICE_ROOM.get(env.DEVICE_ROOM.idFromName(device.id));
    const res = await stub.fetch(new Request(`https://device-room/contain?device_id=${encodeURIComponent(device.id)}`, { method: "POST", headers, body }));
    if (!res.ok) return { delivered: false };
    const out = (await res.json()) as { sockets_closed?: unknown };
    return { delivered: true, sockets_closed: typeof out.sockets_closed === "number" ? out.sockets_closed : 0 };
  } catch {
    return { delivered: false };
  }
}

function cleanReason(raw: unknown): string | null | undefined {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") return undefined;
  const reason = raw.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  return reason.length <= 256 ? reason || null : undefined;
}

export async function handleContain(
  request: Request,
  env: ContainmentEnv,
  store: ControlPlaneStore,
  issuer: string,
  deviceId: string,
  auth: AdminAuthOptions = {},
): Promise<Response> {
  const actor = await authenticateAdmin(request, store, env, issuer, { ...auth, mutating: true, requireFresh: true });
  if (actor instanceof Response) return actor;
  let body: { mode?: unknown; reason?: unknown };
  try {
    body = await readRequestJsonLimited(request, 4096);
  } catch {
    return json({ error: "invalid_request", field: "body" }, { status: 400, noStore: true });
  }
  if (!isContainmentMode(body.mode)) return json({ error: "invalid_request", field: "mode" }, { status: 400, noStore: true });
  const reason = cleanReason(body.reason);
  if (reason === undefined) return json({ error: "invalid_request", field: "reason" }, { status: 400, noStore: true });
  const db = sqlDb(env);
  if (!db || !env.SESSION_SECRET) return json({ error: "storage_unavailable" }, { status: 503, noStore: true });
  const device = await store.getDevice(deviceId);
  // The owner governs every device in the tenant; an admin bearer must be able to operate this one.
  const allowed = device && device.tenant_id === actor.tenant_id && (actor.kind === "owner"
    || device.principal_id === actor.principal_id || (await store.canOperateDevice(device.id, actor.principal_id, actor.tenant_id)));
  if (!device || !allowed) return json({ error: "not_found" }, { status: 404, noStore: true });

  const existing = await containmentRow(db, deviceId);
  const reuse = existing && (existing.mode === "wipe" || existing.mode === body.mode);
  let tombstone: Tombstone;
  let revoked: Record<string, number> = {};
  if (existing && reuse) {
    tombstone = tombstoneOf(existing);
  } else {
    tombstone = await signTombstone(env.SESSION_SECRET, {
      device_id: device.id, tenant_id: device.tenant_id, mode: body.mode, contained_at_ms: Date.now(),
    });
    try {
      revoked = await commitContainment(db, tombstone, reason);
    } catch {
      // The batch is all-or-nothing: nothing was revoked, so the caller may retry.
      return json({ error: "storage_unavailable", contained: false }, { status: 503, noStore: true });
    }
  }
  const room = await containRoom(env, device, tombstone, reason);
  const facts = { mode: tombstone.mode, room_delivered: room.delivered, actor: actor.kind };
  await store.appendAudit({
    id: randomId("aud_"), tenant_id: device.tenant_id, principal_id: actor.principal_id, device_id: device.id,
    kind: "device.contained", summary: `device contained (${tombstone.mode})`, created_at: nowIso(), meta: facts,
  }).catch(() => undefined);
  await appendAuditLedger(env, { kind: "device.contained", actor: actor.kind, subject: device.id, detail: facts });
  return json({
    ok: room.delivered,
    device_id: device.id,
    mode: tombstone.mode,
    tombstone,
    already_contained: Boolean(reuse),
    revoked,
    room,
    ...(room.delivered ? {} : { next_action: "retry_contain" }),
  }, { status: room.delivered ? 200 : 202, noStore: true });
}

export async function handleWipeAck(
  request: Request,
  env: ContainmentEnv,
  store: ControlPlaneStore,
  deviceId: string,
): Promise<Response> {
  let body: { acked_at_ms?: unknown; signature?: unknown; tombstone_sig?: unknown };
  try {
    body = await readRequestJsonLimited(request, 2048);
  } catch {
    return json({ error: "invalid_request" }, { status: 400, noStore: true });
  }
  const db = sqlDb(env);
  if (!db) return json({ error: "storage_unavailable" }, { status: 503, noStore: true });
  const row = await containmentRow(db, deviceId);
  if (!row || row.mode !== "wipe") return json({ error: "not_found" }, { status: 404, noStore: true });
  const acked = body.acked_at_ms;
  const now = Date.now();
  if (typeof body.signature !== "string" || body.tombstone_sig !== row.tombstone_sig || !Number.isSafeInteger(acked)
    || (acked as number) < Number(row.contained_at_ms) || (acked as number) > now + WIPE_ACK_FUTURE_SKEW_MS) {
    return json({ error: "invalid_wipe_ack" }, { status: 401, noStore: true });
  }
  const device = await store.getDevice(deviceId);
  const message = wipeAckMessage(deviceId, row.tombstone_sig, acked as number);
  if (!device || !(await verifyEd25519Hex(device.public_key, message, body.signature))) {
    return json({ error: "invalid_wipe_ack" }, { status: 401, noStore: true });
  }
  if (row.wipe_acked_at_ms !== null) {
    return json({ ok: true, device_id: deviceId, wipe_acked_at_ms: Number(row.wipe_acked_at_ms), already_acked: true }, { noStore: true });
  }
  await db.prepare(
    `UPDATE device_containment SET wipe_acked_at_ms = ? WHERE device_id = ? AND mode = 'wipe' AND wipe_acked_at_ms IS NULL`,
  ).bind(acked, deviceId).run();
  await appendAuditLedger(env, { kind: "device.wipe_acked", actor: "device", subject: deviceId, detail: { acked_at_ms: acked as number } });
  return json({ ok: true, device_id: deviceId, wipe_acked_at_ms: acked, already_acked: false }, { noStore: true });
}

/** Routes for `/v1/devices/:id/contain` and `/v1/devices/:id/wipe-ack`; null otherwise. */
export function routeContainment(
  request: Request,
  env: ContainmentEnv,
  store: ControlPlaneStore,
  issuer: string,
  url: URL,
  auth: AdminAuthOptions = {},
): Promise<Response> | null {
  const match = /^\/v1\/devices\/([A-Za-z0-9_-]{1,128})\/(contain|wipe-ack)$/.exec(url.pathname);
  if (!match) return null;
  if (request.method !== "POST") return Promise.resolve(json({ error: "method_not_allowed" }, { status: 405 }));
  return match[2] === "contain"
    ? handleContain(request, env, store, issuer, match[1]!, auth)
    : handleWipeAck(request, env, store, match[1]!);
}
