/**
 * Signed device-containment tombstone (#374).
 *
 * A tombstone is a non-secret, server-signed statement that a device was
 * contained: `HMAC-SHA256(SESSION_SECRET, "ownmesh.device-tombstone/v2\n" +
 * device_id + "\n" + tenant_id + "\n" + mode + "\n" + contained_at_ms)`.
 * It rides on `control.wipe` frames and on 410 Gone reconnect answers, and a
 * device's signed wipe acknowledgment must quote its `sig`.
 */
import { bytesToBase64Url, constantTimeEqual } from "./util.ts";

export type ContainmentMode = "revoke" | "wipe";

export type Tombstone = {
  v: 2;
  device_id: string;
  tenant_id: string;
  mode: ContainmentMode;
  contained_at_ms: number;
  sig: string;
};

const CONTEXT = "ownmesh.device-tombstone/v2";
const ID = /^[A-Za-z0-9_-]{1,128}$/;

export function isContainmentMode(value: unknown): value is ContainmentMode {
  return value === "revoke" || value === "wipe";
}

export function isTombstone(value: unknown): value is Tombstone {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const t = value as Record<string, unknown>;
  return t.v === 2 && typeof t.device_id === "string" && ID.test(t.device_id)
    && typeof t.tenant_id === "string" && ID.test(t.tenant_id) && isContainmentMode(t.mode)
    && Number.isSafeInteger(t.contained_at_ms) && (t.contained_at_ms as number) > 0
    && typeof t.sig === "string" && /^[A-Za-z0-9_-]{43}$/.test(t.sig);
}

function canonical(t: Omit<Tombstone, "v" | "sig">): string {
  return [CONTEXT, t.device_id, t.tenant_id, t.mode, String(t.contained_at_ms)].join("\n");
}

async function hmac(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return bytesToBase64Url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message))));
}

export async function signTombstone(secret: string, body: Omit<Tombstone, "v" | "sig">): Promise<Tombstone> {
  if (!secret) throw new Error("session_secret_required");
  return { v: 2, ...body, sig: await hmac(secret, canonical(body)) };
}

export async function verifyTombstone(secret: string, t: Tombstone): Promise<boolean> {
  if (!secret || !isTombstone(t)) return false;
  return constantTimeEqual(await hmac(secret, canonical(t)), t.sig);
}

/** Canonical bytes a device signs (Ed25519, its enrolled key) to acknowledge a wipe. */
export function wipeAckMessage(deviceId: string, tombstoneSig: string, ackedAtMs: number): string {
  return ["ownmesh.wipe-ack/v2", deviceId, tombstoneSig, String(ackedAtMs)].join("\n");
}
