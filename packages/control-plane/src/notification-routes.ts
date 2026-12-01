/**
 * Owner management endpoints for outbound approval webhook targets (#389).
 *
 *   GET  /settings/webhooks          list (adapter, host, enabled; never URL paths or secrets)
 *   POST /settings/webhooks          create {adapter, url, secret?}
 *   POST /settings/webhooks/delete   {id}
 *   POST /settings/webhooks/enable   {id, enabled}
 *   POST /settings/webhooks/rotate   {id} (generic: new secret, old kept for verification)
 *
 * Every route needs an owner session; POSTs also need a same-origin JSON
 * request. URLs pass the SSRF guard (including DNS) at registration and again
 * before every dispatch.
 */
import type { ControlPlaneStore } from "./store.ts";
import { decryptTargetField, encryptTargetField, type NotificationTargetRecord } from "./notification-targets.ts";
import { ownerSessionFromRequest, type OwnerAuthEnv } from "./owner-session.ts";
import { passkeyError, passkeyRequest } from "./owner-webauthn.ts";
import { json, nowIso, randomToken } from "./util.ts";
import { cloudflareDohResolver, guardWebhookUrl, isWebhookAdapter, type DnsResolver, type WebhookAdapter } from "./webhook-ssrf.ts";

export type NotificationRouteDeps = { resolver?: DnsResolver };

const MAX_SECRET_LENGTH = 512;

function generatedWebhookSecret(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `whsec_${btoa(binary)}`;
}

/** The stored secret for an adapter; `generated` is returned to the owner once. */
function resolveSecret(adapter: WebhookAdapter, raw: unknown): { secret: string | null; generated: boolean } | null {
  if (raw !== undefined && (typeof raw !== "string" || raw.length > MAX_SECRET_LENGTH || /[\u0000-\u001f]/.test(raw))) return null;
  const supplied = typeof raw === "string" && raw !== "" ? raw : null;
  switch (adapter) {
    case "generic":
      if (supplied && supplied.length < 16) return null;
      return supplied ? { secret: supplied, generated: false } : { secret: generatedWebhookSecret(), generated: true };
    case "pushover":
      return supplied && /^[A-Za-z0-9]{20,40}:[A-Za-z0-9]{20,40}$/.test(supplied) ? { secret: supplied, generated: false } : null;
    case "ntfy":
      return { secret: supplied, generated: false };
    case "slack":
    case "discord":
      // The vendor webhook URL is itself the credential.
      return { secret: null, generated: false };
  }
}

async function listTargets(store: ControlPlaneStore, secret: string, principalId: string): Promise<Response> {
  const records = await store.notifications.list(principalId);
  const targets = await Promise.all(records.map(async (record) => {
    const url = await decryptTargetField(secret, record.id, "url", record.url_encrypted);
    let host: string | null = null;
    try {
      host = url ? new URL(url).hostname : null;
    } catch {
      host = null;
    }
    return { id: record.id, adapter: record.adapter, host, enabled: record.enabled, has_secret: record.secret_encrypted !== null, created_at: record.created_at };
  }));
  return json({ targets }, { noStore: true });
}

async function createTarget(
  store: ControlPlaneStore,
  secret: string,
  principalId: string,
  body: Record<string, unknown>,
  issuer: string,
  deps: NotificationRouteDeps,
): Promise<Response> {
  if (!isWebhookAdapter(body.adapter)) return passkeyError("invalid_adapter", 400);
  const adapter = body.adapter;
  const verdict = await guardWebhookUrl(adapter, body.url, deps.resolver ?? cloudflareDohResolver(), issuer);
  if (!verdict.ok) return json({ error: "webhook_url_rejected", reason: verdict.reason }, { status: 400, noStore: true });
  const resolved = resolveSecret(adapter, body.secret);
  if (!resolved) return passkeyError("invalid_secret", 400);
  const id = randomToken("ntg_");
  const now = nowIso();
  const record: NotificationTargetRecord = {
    id,
    principal_id: principalId,
    adapter,
    url_encrypted: await encryptTargetField(secret, id, "url", verdict.url.toString()),
    secret_encrypted: resolved.secret ? await encryptTargetField(secret, id, "secret", resolved.secret) : null,
    secret_prev_encrypted: null,
    enabled: true,
    created_at: now,
    updated_at: now,
  };
  if (!(await store.notifications.put(record))) return passkeyError("webhook_limit", 409);
  return json(
    { id, adapter, host: verdict.url.hostname, enabled: true, ...(resolved.generated ? { secret: resolved.secret } : {}) },
    { status: 201, noStore: true },
  );
}

async function rotateTarget(store: ControlPlaneStore, secret: string, principalId: string, id: string): Promise<Response> {
  const record = (await store.notifications.list(principalId)).find((t) => t.id === id);
  if (!record || record.adapter !== "generic") return passkeyError("not_found", 404);
  const current = record.secret_encrypted
    ? await decryptTargetField(secret, id, "secret", record.secret_encrypted)
    : null;
  const next = generatedWebhookSecret();
  const ok = await store.notifications.rotateSecret(
    principalId,
    id,
    await encryptTargetField(secret, id, "secret", next),
    current ? await encryptTargetField(secret, id, "secret_prev", current) : null,
    nowIso(),
  );
  return ok ? json({ id, secret: next }, { noStore: true }) : passkeyError("not_found", 404);
}

export function isNotificationTargetPath(path: string): boolean {
  return /^\/settings\/webhooks(?:\/(?:delete|enable|rotate))?$/.test(path);
}

/** Webhook management routes (callers check isNotificationTargetPath first). */
export async function handleNotificationTargets(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
  deps: NotificationRouteDeps = {},
): Promise<Response> {
  const path = new URL(request.url).pathname;
  const secret = env.SESSION_SECRET;
  if (request.method === "GET" && path === "/settings/webhooks") {
    const session = await ownerSessionFromRequest(request, store, env, issuer);
    if (!session || !secret) return passkeyError("unauthorized", 401);
    return listTargets(store, secret, session.principal.id);
  }
  if (request.method !== "POST") return passkeyError("method_not_allowed", 405);
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  const session = await ownerSessionFromRequest(request, store, env, issuer);
  if (!session || !secret) return passkeyError("unauthorized", 401);
  const principalId = session.principal.id;
  const id = typeof body.id === "string" ? body.id : "";
  switch (path) {
    case "/settings/webhooks":
      return createTarget(store, secret, principalId, body, issuer, deps);
    case "/settings/webhooks/delete":
      return (await store.notifications.delete(principalId, id)) ? json({ ok: true }, { noStore: true }) : passkeyError("not_found", 404);
    case "/settings/webhooks/enable":
      if (typeof body.enabled !== "boolean") return passkeyError("invalid_request", 400);
      return (await store.notifications.setEnabled(principalId, id, body.enabled, nowIso()))
        ? json({ ok: true }, { noStore: true })
        : passkeyError("not_found", 404);
    case "/settings/webhooks/rotate":
      return rotateTarget(store, secret, principalId, id);
    default:
      return passkeyError("not_found", 404);
  }
}
