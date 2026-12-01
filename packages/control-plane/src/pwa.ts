import { assetPath } from "./auth-assets.ts";
import { OWNER_ID, ownerSessionFromRequest, type OwnerAuthEnv } from "./owner-session.ts";
import { passkeyError, passkeyRequest } from "./owner-webauthn.ts";
import type { ControlPlaneStore } from "./store.ts";
import { json, nowIso, randomToken } from "./util.ts";
import { parsePushKeys, pushEndpointAllowed, vapidPublicKey, type PushEnv } from "./web-push.ts";

/**
 * Installable approval app: web app manifest, service worker, and the
 * endpoints a signed-in owner uses to (un)subscribe this browser to approval
 * notifications. The worker shows a fixed, localized notification and only
 * ever opens `/approve` (NOTIF-INV-1, NOTIF-INV-2 in web-push.ts).
 */

const SERVICE_WORKER_JS = String.raw`"use strict";
const TEXT = {
  en: ["OwnMesh approval requested", "An operation is waiting for your decision. Open OwnMesh to review it."],
  ja: ["OwnMesh 承認リクエスト", "操作があなたの判断を待っています。OwnMesh を開いて確認してください。"],
  zh: ["OwnMesh 批准请求", "有操作正在等待你的决定。打开 OwnMesh 进行审核。"],
  ru: ["Запрос одобрения OwnMesh", "Операция ждёт вашего решения. Откройте OwnMesh, чтобы проверить её."],
};
const OPERATION = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;
const TAG = /^apq-[A-Za-z0-9_-]{1,28}$/;
const text = () => TEXT[String(self.navigator.language || "en").slice(0, 2).toLowerCase()] || TEXT.en;

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("push", (event) => {
  let message = {};
  try {
    message = event.data ? event.data.json() : {};
  } catch (_ignored) {
    message = {};
  }
  const op = typeof message.operation_id === "string" && OPERATION.test(message.operation_id) ? message.operation_id : "";
  const tag = typeof message.tag === "string" && TAG.test(message.tag) ? message.tag : "ownmesh-approval";
  const [title, body] = text();
  // Always show a notification: browsers revoke subscriptions that push silently.
  event.waitUntil(self.registration.showNotification(title, {
    body,
    tag,
    icon: "__ICON__",
    data: { url: op ? "/approve?operation_id=" + encodeURIComponent(op) : "/approve" },
  }));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const target = new URL((event.notification.data && event.notification.data.url) || "/approve", self.location.origin);
  if (target.origin !== self.location.origin || target.pathname !== "/approve") return;
  event.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((windows) => {
    for (const client of windows) {
      if (new URL(client.url).origin === self.location.origin && "navigate" in client) {
        return client.focus().then(() => client.navigate(target.href));
      }
    }
    return self.clients.openWindow(target.href);
  }));
});
`.replace("__ICON__", assetPath("wordmark.svg"));

function staticHeaders(contentType: string, csp?: string): Headers {
  const headers = new Headers({
    "content-type": contentType,
    "cache-control": "no-cache",
    "cross-origin-resource-policy": "same-origin",
    "x-content-type-options": "nosniff",
  });
  if (csp) headers.set("content-security-policy", csp);
  return headers;
}

/** `/manifest.webmanifest` and `/sw.js`; null for any other request. */
export function servePwa(request: Request): Response | null {
  if (request.method !== "GET") return null;
  const path = new URL(request.url).pathname;
  if (path === "/manifest.webmanifest") return serveManifest();
  return path === "/sw.js" ? serveServiceWorker() : null;
}

function serveManifest(): Response {
  const manifest = {
    id: "/approve",
    name: "OwnMesh",
    short_name: "OwnMesh",
    start_url: "/approve",
    scope: "/",
    display: "standalone",
    background_color: "#f5f6f8",
    theme_color: "#2b44c7",
    icons: [{ src: assetPath("wordmark.svg"), sizes: "any", type: "image/svg+xml", purpose: "any" }],
  };
  return new Response(JSON.stringify(manifest), { headers: staticHeaders("application/manifest+json; charset=utf-8") });
}

function serveServiceWorker(): Response {
  return new Response(SERVICE_WORKER_JS, {
    headers: staticHeaders("text/javascript; charset=utf-8", "default-src 'none'; img-src 'self'"),
  });
}

/** Store this browser's push subscription for the signed-in owner. */
export async function handlePushSubscription(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv & PushEnv,
  issuer: string,
  action: "subscribe" | "unsubscribe",
): Promise<Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  if (!(await ownerSessionFromRequest(request, store, env, issuer))) return passkeyError("unauthorized", 401);
  if (action === "unsubscribe") {
    if (typeof body.endpoint === "string") await store.owner.deletePushSubscription(OWNER_ID, body.endpoint);
    return json({ ok: true }, { noStore: true });
  }
  if (!vapidPublicKey(env)) return passkeyError("push_unavailable", 503);
  if (!pushEndpointAllowed(body.endpoint)) return passkeyError("push_endpoint_rejected", 400);
  const keys = parsePushKeys(body.keys);
  if (!keys) return passkeyError("invalid_request", 400);
  const stored = await store.owner.putPushSubscription({
    id: randomToken("psh_"),
    principal_id: OWNER_ID,
    endpoint: body.endpoint as string,
    p256dh: keys.p256dh,
    auth: keys.auth,
    created_at: nowIso(),
    consecutive_failures: 0,
  });
  return stored ? json({ ok: true }, { noStore: true }) : passkeyError("push_limit", 409);
}
