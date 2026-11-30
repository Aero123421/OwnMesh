/**
 * DeviceRoom SRE RPCs (#374, #375): stolen-device containment and global
 * lockdown, handled inside the room without touching D1.
 *
 * - `POST /contain` (signed internal context `op: "contain"`): persists the
 *   signed tombstone in room storage, sends `control.wipe` (mode `wipe`) or
 *   `control.revoke` to live Agent sockets, and closes every socket with 4403.
 * - `POST /lockdown` (signed internal context `op: "lockdown"`): sends
 *   `control.lockdown` and closes every socket with 4008.
 * - `GET /ws` on a contained room answers 410 Gone with the tombstone, so an
 *   offline device that reconnects learns it was contained even when D1 is
 *   unreachable.
 *
 * Both RPCs run before the room's storage-broken and D1 revalidation gates:
 * a degraded D1 or a broken room never delays termination.
 */
import type { DeviceAuthLease } from "./device-room-lease.ts";
import { isTombstone, verifyTombstone, type ContainmentMode, type Tombstone } from "./tombstone.ts";
import {
  internalContextHeaderName,
  json,
  nowIso,
  randomId,
  readRequestTextLimited,
  sha256Hex,
  verifyInternalContext,
  type InternalContextOp,
} from "./util.ts";

export const ROOM_TOMBSTONE_KEY = "sre:tombstone";
export const CLOSE_CONTAINED = 4403;
export const CLOSE_LOCKDOWN = 4008;
const DEVICE_PROTOCOL = "ownmesh.device/1.0";
const MAX_BODY = 4096;

export type RoomSreHost = {
  state: DurableObjectState;
  env: { SESSION_SECRET?: string };
  wsSessions: Map<WebSocket, string>;
  authLease: DeviceAuthLease;
  failClosedAll(reason: string, code?: number): void;
};

type Attachment = { role?: string } | null;

function controlFrame(type: string, deviceId: string, payload: Record<string, unknown>): string {
  return JSON.stringify({
    protocol: DEVICE_PROTOCOL, message_id: randomId("msg_"), type, device_id: deviceId, seq: 0, sent_at: nowIso(), payload,
  });
}

/** Every socket the runtime holds (hibernated ones included) plus the session map. */
function liveSockets(room: RoomSreHost): WebSocket[] {
  const sockets = new Set<WebSocket>(room.wsSessions.keys());
  try {
    for (const ws of room.state.getWebSockets()) sockets.add(ws);
  } catch {
    /* no hibernation API in this runtime */
  }
  return [...sockets];
}

/** Notify (agents only, when a frame is given), then close every socket with `code`. */
function terminate(room: RoomSreHost, code: number, reason: string, frame: string | null): number {
  const sockets = liveSockets(room);
  for (const ws of sockets) {
    let role: string | undefined;
    try {
      role = (ws.deserializeAttachment() as Attachment)?.role;
    } catch {
      role = undefined;
    }
    if (frame && role === "agent") {
      try {
        ws.send(frame);
      } catch {
        /* closed */
      }
    }
    if (!room.wsSessions.has(ws)) {
      try {
        ws.close(code, reason);
      } catch {
        /* closed */
      }
    }
  }
  room.failClosedAll(reason, code);
  return sockets.length;
}

async function verifiedBody(
  room: RoomSreHost,
  request: Request,
  op: InternalContextOp,
  path: string,
  deviceId: string,
): Promise<{ ok: true; body: Record<string, unknown> } | { ok: false; response: Response }> {
  let raw: string;
  try {
    raw = await readRequestTextLimited(request, MAX_BODY);
  } catch {
    return { ok: false, response: json({ error: "payload_too_large" }, { status: 413 }) };
  }
  const ctx = await verifyInternalContext(room.env.SESSION_SECRET, request.headers.get(internalContextHeaderName()), {
    op, device_id: deviceId, method: "POST", path, body_sha256: await sha256Hex(raw),
  });
  if (!ctx.ok) return { ok: false, response: json({ error: ctx.error }, { status: ctx.status }) };
  try {
    const body = JSON.parse(raw) as unknown;
    if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error("shape");
    return { ok: true, body: body as Record<string, unknown> };
  } catch {
    return { ok: false, response: json({ error: "bad_json" }, { status: 400 }) };
  }
}

async function contain(room: RoomSreHost, request: Request, deviceId: string): Promise<Response> {
  const parsed = await verifiedBody(room, request, "contain", "/contain", deviceId);
  if (!parsed.ok) return parsed.response;
  const { tombstone, reason } = parsed.body as { tombstone?: unknown; reason?: unknown };
  if (!isTombstone(tombstone) || tombstone.device_id !== deviceId
    || !(await verifyTombstone(room.env.SESSION_SECRET ?? "", tombstone))) {
    return json({ error: "invalid_tombstone" }, { status: 400 });
  }
  let persisted = true;
  try {
    await room.state.storage.put(ROOM_TOMBSTONE_KEY, tombstone);
  } catch {
    persisted = false; // D1 holds the authoritative tombstone; still terminate now.
  }
  await room.authLease.revoke();
  const mode: ContainmentMode = tombstone.mode;
  const frame = controlFrame(mode === "wipe" ? "control.wipe" : "control.revoke", deviceId, {
    mode, tombstone, ...(typeof reason === "string" && reason ? { reason: reason.slice(0, 256) } : {}),
  });
  const closed = terminate(room, CLOSE_CONTAINED, "device contained", frame);
  return json({ ok: true, sockets_closed: closed, tombstone_persisted: persisted });
}

async function lockdown(room: RoomSreHost, request: Request, deviceId: string): Promise<Response> {
  const parsed = await verifiedBody(room, request, "lockdown", "/lockdown", deviceId);
  if (!parsed.ok) return parsed.response;
  const epoch = parsed.body.epoch;
  if (!Number.isSafeInteger(epoch) || (epoch as number) < 1) return json({ error: "invalid_epoch" }, { status: 400 });
  await room.authLease.revoke();
  const frame = controlFrame("control.lockdown", deviceId, { epoch });
  const closed = terminate(room, CLOSE_LOCKDOWN, "lockdown", frame);
  return json({ ok: true, sockets_closed: closed, epoch });
}

/** Room-side SRE routes; returns null for every other request. */
export async function routeRoomSre(room: RoomSreHost, request: Request, url: URL, deviceId: string): Promise<Response | null> {
  const path = url.pathname;
  if (request.method === "POST" && path.endsWith("/contain")) return contain(room, request, deviceId);
  if (request.method === "POST" && path.endsWith("/lockdown")) return lockdown(room, request, deviceId);
  if (path.endsWith("/ws")) {
    let tombstone: Tombstone | undefined;
    try {
      tombstone = await room.state.storage.get<Tombstone>(ROOM_TOMBSTONE_KEY);
    } catch {
      return json({ error: "storage_unavailable" }, { status: 503 });
    }
    if (tombstone) return json({ error: "device_contained", tombstone }, { status: 410, noStore: true });
  }
  return null;
}
