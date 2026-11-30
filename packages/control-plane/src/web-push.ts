import type { OwnerPushSubscription } from "./owner-store.ts";
import type { ControlPlaneStore } from "./store.ts";
import { base64UrlToBytes, bytesToBase64Url, nowIso } from "./util.ts";

/**
 * Zero-dependency Web Push for approval notifications (#388) on WebCrypto:
 * RFC 8030 delivery, RFC 8291 message encryption (RFC 8188 `aes128gcm`), and
 * RFC 8292 VAPID (ES256 JWT). Push is opt-in: it runs only when the Wrangler
 * secrets VAPID_PUBLIC_KEY, VAPID_PRIVATE_KEY, and VAPID_SUBJECT are all set.
 *
 * Notification invariants:
 * NOTIF-INV-1 Pointer-only payload from a fixed control-plane template:
 *             operation id and opaque tag; never arguments, paths, tokens, or AI text.
 * NOTIF-INV-2 No authority: a notification has no approve action. It only opens
 *             /approve, which still needs a session and a fresh passkey to decide.
 * NOTIF-INV-3 Opaque `Topic` (`apq-` + truncated HMAC) and a TTL no longer than
 *             the approval's remaining lifetime.
 * NOTIF-INV-4 No silent or retraction pushes; a decision page closes its own
 *             notification locally (see auth-client-js.ts).
 * NOTIF-INV-5 Only server-validated identifiers enter the payload, so no
 *             BiDi, invisible, or control characters reach the notification.
 * NOTIF-INV-6 The approval page separates verified facts from AI-supplied text
 *             (approve-ui.ts).
 * Endpoints are HTTPS on known push services only (SSRF guard), checked when a
 * browser subscribes and again before each send. A 404 or 410 deletes the
 * subscription.
 */

export type PushEnv = {
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  VAPID_SUBJECT?: string;
  SESSION_SECRET?: string;
};

export type PushKeys = { p256dh: string; auth: string };

export type SenderKeys = { privateKey: CryptoKey; publicKey: Uint8Array };

type Fetcher = (input: string, init: RequestInit) => Promise<Response>;

const PUSH_HOST_SUFFIXES = ["fcm.googleapis.com", "push.services.mozilla.com", "push.apple.com", "notify.windows.com"];
const RECORD_SIZE = 4096;
const MAX_TTL_SECONDS = 15 * 60;
const VAPID_JWT_SECONDS = 12 * 60 * 60;
const TOPIC_CONTEXT = "ownmesh.push.topic.v1:";
const encoder = new TextEncoder();

function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(parts.reduce((sum, part) => sum + part.length, 0)));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function bytes(value: Uint8Array): Uint8Array<ArrayBuffer> {
  return concat(value);
}

async function hkdf(salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array<ArrayBuffer>> {
  const key = await crypto.subtle.importKey("raw", bytes(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: bytes(salt), info: bytes(info) }, key, length * 8);
  return new Uint8Array(bits);
}

/** An uncompressed P-256 point (65 bytes) as base64url, or null. */
function p256Point(value: string | undefined): Uint8Array | null {
  const point = value ? base64UrlToBytes(value) : null;
  return point && point.length === 65 && point[0] === 4 ? point : null;
}

/** A browser subscription's keys when both have the RFC 8291 sizes. */
export function parsePushKeys(value: unknown): PushKeys | null {
  const keys = value as Partial<PushKeys> | null;
  if (!keys || typeof keys.p256dh !== "string" || typeof keys.auth !== "string") return null;
  return p256Point(keys.p256dh) && base64UrlToBytes(keys.auth)?.length === 16 ? { p256dh: keys.p256dh, auth: keys.auth } : null;
}

/** SSRF guard: HTTPS on the default port, no credentials, a known push service host. */
export function pushEndpointAllowed(endpoint: unknown): URL | null {
  if (typeof endpoint !== "string" || endpoint.length > 2048) return null;
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.port !== "" || url.username || url.password || url.hash) return null;
  const host = url.hostname.toLowerCase();
  return PUSH_HOST_SUFFIXES.some((suffix) => host === suffix || host.endsWith(`.${suffix}`)) ? url : null;
}

/** The VAPID application server key browsers subscribe with, when push is fully configured. */
export function vapidPublicKey(env: PushEnv): string | null {
  const subject = env.VAPID_SUBJECT || "";
  const configured =
    p256Point(env.VAPID_PUBLIC_KEY) &&
    base64UrlToBytes(env.VAPID_PRIVATE_KEY || "")?.length === 32 &&
    (/^mailto:[^\s@]+@[^\s@]+$/.test(subject) || /^https:\/\/[^\s]+$/.test(subject));
  return configured ? env.VAPID_PUBLIC_KEY! : null;
}

/** Import a raw P-256 private scalar; WebCrypto needs the public point alongside it. */
export async function importP256PrivateKey(
  privateScalar: string,
  publicPoint: Uint8Array,
  algorithm: "ECDSA" | "ECDH",
): Promise<CryptoKey> {
  const jwk: JsonWebKey = {
    kty: "EC",
    crv: "P-256",
    d: privateScalar,
    x: bytesToBase64Url(publicPoint.slice(1, 33)),
    y: bytesToBase64Url(publicPoint.slice(33, 65)),
  };
  return crypto.subtle.importKey("jwk", jwk, { name: algorithm, namedCurve: "P-256" }, false, algorithm === "ECDSA" ? ["sign"] : ["deriveBits"]);
}

/** RFC 8292 `Authorization: vapid t=<ES256 JWT>, k=<public key>` for one push service origin. */
export async function vapidAuthorization(env: PushEnv, endpoint: URL, nowSeconds = Math.floor(Date.now() / 1000)): Promise<string> {
  const publicKey = vapidPublicKey(env);
  if (!publicKey) throw new Error("vapid_unconfigured");
  const key = await importP256PrivateKey(env.VAPID_PRIVATE_KEY!, p256Point(publicKey)!, "ECDSA");
  const segment = (value: unknown) => bytesToBase64Url(encoder.encode(JSON.stringify(value)));
  const unsigned = `${segment({ typ: "JWT", alg: "ES256" })}.${segment({
    aud: endpoint.origin,
    exp: nowSeconds + VAPID_JWT_SECONDS,
    sub: env.VAPID_SUBJECT,
  })}`;
  // WebCrypto ECDSA emits IEEE P1363 r||s, which is exactly the JWS ES256 form.
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(unsigned)));
  return `vapid t=${unsigned}.${bytesToBase64Url(signature)}, k=${publicKey}`;
}

/**
 * RFC 8291 encryption of one push message into a single `aes128gcm` record.
 * `salt` and `sender` are injectable only so the RFC test vector can be replayed.
 */
export async function encryptPushPayload(
  plaintext: Uint8Array,
  keys: PushKeys,
  options: { salt?: Uint8Array; sender?: SenderKeys } = {},
): Promise<Uint8Array> {
  const uaPublic = p256Point(keys.p256dh);
  const authSecret = base64UrlToBytes(keys.auth);
  if (!uaPublic || authSecret?.length !== 16) throw new Error("invalid_push_keys");
  if (plaintext.length > RECORD_SIZE - 17 - 86) throw new Error("push_payload_too_large");
  let sender = options.sender;
  if (!sender) {
    const pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
    sender = { privateKey: pair.privateKey, publicKey: new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey) as ArrayBuffer) };
  }
  const salt = options.salt ?? crypto.getRandomValues(new Uint8Array(16));
  const uaKey = await crypto.subtle.importKey("raw", bytes(uaPublic), { name: "ECDH", namedCurve: "P-256" }, false, []);
  // Workers' type declarations spell the ECDH peer key `$public`; the runtime reads `public`.
  const ecdh = { name: "ECDH", public: uaKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
  const ecdhSecret = new Uint8Array(await crypto.subtle.deriveBits(ecdh, sender.privateKey, 256));
  const keyInfo = concat(encoder.encode("WebPush: info\0"), uaPublic, sender.publicKey);
  const ikm = await hkdf(authSecret, ecdhSecret, keyInfo, 32);
  const cek = await hkdf(salt, ikm, encoder.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, encoder.encode("Content-Encoding: nonce\0"), 12);
  const aesKey = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const padded = concat(plaintext, new Uint8Array([2]));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, aesKey, padded));
  const header = new Uint8Array(21);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, RECORD_SIZE);
  header[20] = sender.publicKey.length;
  return concat(header, sender.publicKey, ciphertext);
}

/** NOTIF-INV-3: opaque, stable per operation, valid RFC 8030 Topic (<= 32 base64url chars). */
export async function approvalTopic(env: PushEnv, operationId: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.SESSION_SECRET || ""), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(TOPIC_CONTEXT + operationId)));
  return `apq-${bytesToBase64Url(mac.slice(0, 8))}`;
}

/** Seconds the notification may wait in the push service; 0 means the approval already expired. */
export function approvalTtlSeconds(expiresAt: string | null | undefined, nowMs = Date.now()): number {
  const expiry = expiresAt ? Date.parse(expiresAt) : Number.NaN;
  if (!Number.isFinite(expiry)) return MAX_TTL_SECONDS;
  return Math.max(0, Math.min(MAX_TTL_SECONDS, Math.floor((expiry - nowMs) / 1000)));
}

export type ApprovalPushTarget = { operation_id: string; principal: string; expires_at?: string | null };

export type PushSummary = { sent: number; pruned: number; failed: number };

async function deliver(
  env: PushEnv,
  subscription: OwnerPushSubscription,
  payload: Uint8Array,
  topic: string,
  ttl: number,
  fetcher: Fetcher,
): Promise<"ok" | "failed" | "gone"> {
  const endpoint = pushEndpointAllowed(subscription.endpoint);
  if (!endpoint) return "gone";
  try {
    const response = await fetcher(endpoint.toString(), {
      method: "POST",
      redirect: "manual",
      headers: {
        authorization: await vapidAuthorization(env, endpoint),
        "content-encoding": "aes128gcm",
        "content-type": "application/octet-stream",
        ttl: String(ttl),
        topic,
        urgency: "high",
      },
      body: await encryptPushPayload(payload, subscription) as Uint8Array<ArrayBuffer>,
    });
    if (response.status === 404 || response.status === 410) return "gone";
    return response.status >= 200 && response.status < 300 ? "ok" : "failed";
  } catch {
    return "failed";
  }
}

/**
 * Notify the owner's subscribed browsers that one operation waits for approval.
 * Best effort and off the request path: callers hand it to `ctx.waitUntil`.
 */
export async function sendApprovalPush(
  store: ControlPlaneStore,
  env: PushEnv,
  op: ApprovalPushTarget,
  fetcher: Fetcher = (input, init) => fetch(input, init),
): Promise<PushSummary> {
  const summary: PushSummary = { sent: 0, pruned: 0, failed: 0 };
  const ttl = approvalTtlSeconds(op.expires_at);
  if (!vapidPublicKey(env) || ttl === 0 || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(op.operation_id)) return summary;
  const subscriptions = await store.owner.listPushSubscriptions(op.principal);
  if (subscriptions.length === 0) return summary;
  const topic = await approvalTopic(env, op.operation_id);
  const payload = encoder.encode(JSON.stringify({ v: 1, kind: "approval_required", operation_id: op.operation_id, tag: topic }));
  for (const subscription of subscriptions) {
    const outcome = await deliver(env, subscription, payload, topic, ttl, fetcher);
    await store.owner.recordPushDelivery(subscription.id, outcome, nowIso());
    if (outcome === "ok") summary.sent += 1;
    else if (outcome === "gone") summary.pruned += 1;
    else summary.failed += 1;
  }
  return summary;
}
