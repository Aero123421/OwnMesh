import assert from "node:assert/strict";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { CookieJar, ISSUER, OWNER_CODE, SoftAuthenticator, ceremony, ownerEnv, postJson, sqliteStore, type Fetch } from "./__tests__/owner-harness.ts";
import { DeviceRoomHarness } from "./device-room.ts";
import worker, { __setTestStore } from "./index.ts";
import { OperationTracker, createHarnessRouter, handleMcp, type TrackedOperation } from "./mcp.ts";
import { MemoryStore, type ControlPlaneStore, type McpOperationRecord } from "./store.ts";
import { base64UrlToBytes, bytesToBase64Url, randomId } from "./util.ts";
import {
  approvalTopic,
  encryptPushPayload,
  importP256PrivateKey,
  pushEndpointAllowed,
  sendApprovalPush,
  vapidAuthorization,
} from "./web-push.ts";

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const b64 = (value: string) => base64UrlToBytes(value.replace(/\s+/g, ""))!;
const encoder = new TextEncoder();

async function hkdf(salt: Uint8Array, ikm: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt, info }, key, length * 8));
}

/** RFC 8291 receiver: decrypt one aes128gcm record with the subscription's private key. */
async function decrypt(body: Uint8Array, uaPrivate: CryptoKey, uaPublic: Uint8Array, authSecret: Uint8Array): Promise<Uint8Array> {
  const salt = body.slice(0, 16);
  assert.equal(new DataView(body.buffer, body.byteOffset).getUint32(16), 4096);
  const asPublic = body.slice(21, 21 + body[20]!);
  const senderKey = await crypto.subtle.importKey("raw", asPublic, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdhAlgorithm = { name: "ECDH", public: senderKey } as unknown as SubtleCryptoDeriveKeyAlgorithm;
  const ecdh = new Uint8Array(await crypto.subtle.deriveBits(ecdhAlgorithm, uaPrivate, 256));
  const ikm = await hkdf(authSecret, ecdh, Uint8Array.from([...encoder.encode("WebPush: info\0"), ...uaPublic, ...asPublic]), 32);
  const cek = await hkdf(salt, ikm, encoder.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, encoder.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["decrypt"]);
  const padded = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, body.slice(21 + body[20]!)));
  let end = padded.length - 1;
  while (end > 0 && padded[end] === 0) end -= 1;
  assert.equal(padded[end], 2, "last-record delimiter");
  return padded.slice(0, end);
}

async function subscriber() {
  const keys = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey) as ArrayBuffer);
  const auth = crypto.getRandomValues(new Uint8Array(16));
  return { keys, publicKey, auth, p256dh: bytesToBase64Url(publicKey), authB64: bytesToBase64Url(auth) };
}

async function vapidEnv() {
  const keys = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", keys.privateKey) as JsonWebKey;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", keys.publicKey) as ArrayBuffer);
  return {
    keys,
    env: {
      ...(await ownerEnv()),
      VAPID_PUBLIC_KEY: bytesToBase64Url(publicKey),
      VAPID_PRIVATE_KEY: jwk.d!,
      VAPID_SUBJECT: "mailto:owner@example.com",
    },
  };
}

test("RFC 8291 Appendix A: encryption reproduces the published message", async () => {
  const asPublic = b64("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIg Dll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8");
  const sender = { privateKey: await importP256PrivateKey("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw", asPublic, "ECDH"), publicKey: asPublic };
  const body = await encryptPushPayload(
    b64("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"),
    { p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", auth: "BTBZMqHH6r4Tts7J_aSIgg" },
    { salt: b64("DGv6ra1nlYgDCS1FRnbzlw"), sender },
  );
  const expected = b64(`DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml
    mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT
    pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN`);
  // The published body decodes to 144 octets (86-octet header + 58 ciphertext);
  // the example's `Content-Length: 145` line is off by one.
  assert.equal(expected.length, 144);
  assert.deepEqual([...body], [...expected]);
});

test("aes128gcm messages decrypt with the subscriber's key", async () => {
  const ua = await subscriber();
  const plaintext = encoder.encode(JSON.stringify({ v: 1, operation_id: "op_roundtrip" }));
  const body = await encryptPushPayload(plaintext, { p256dh: ua.p256dh, auth: ua.authB64 });
  assert.deepEqual([...(await decrypt(body, ua.keys.privateKey, ua.publicKey, ua.auth))], [...plaintext]);
  await assert.rejects(encryptPushPayload(new Uint8Array(4000), { p256dh: ua.p256dh, auth: ua.authB64 }), /push_payload_too_large/);
});

test("VAPID authorization is an ES256 JWT scoped to the push service origin", async () => {
  const { keys, env } = await vapidEnv();
  const header = await vapidAuthorization(env, new URL("https://fcm.googleapis.com/fcm/send/abc"), 1_800_000_000);
  const match = /^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=(.+)$/.exec(header);
  assert.ok(match, header);
  const [, head, claims, signature, key] = match!;
  assert.equal(key, env.VAPID_PUBLIC_KEY);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(b64(head!))), { typ: "JWT", alg: "ES256" });
  assert.deepEqual(JSON.parse(new TextDecoder().decode(b64(claims!))), {
    aud: "https://fcm.googleapis.com",
    exp: 1_800_000_000 + 12 * 3600,
    sub: "mailto:owner@example.com",
  });
  const valid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    keys.publicKey,
    b64(signature!),
    encoder.encode(`${head}.${claims}`),
  );
  assert.equal(valid, true);
});

test("push endpoints must be HTTPS on a known push service", () => {
  for (const ok of [
    "https://fcm.googleapis.com/fcm/send/abc",
    "https://updates.push.services.mozilla.com/wpush/v2/abc",
    "https://web.push.apple.com/QH8b",
    "https://wns2-par02p.notify.windows.com/w/?token=abc",
  ]) assert.ok(pushEndpointAllowed(ok), ok);
  for (const bad of [
    "http://fcm.googleapis.com/fcm/send/abc",
    "https://fcm.googleapis.com.evil.example/x",
    "https://evilfcm.googleapis.com/x",
    "https://127.0.0.1/x",
    "https://localhost/x",
    "https://user:pass@fcm.googleapis.com/x",
    "https://fcm.googleapis.com:8443/x",
    "https://[::1]/x",
    "ftp://fcm.googleapis.com/x",
    `https://fcm.googleapis.com/${"a".repeat(2100)}`,
    42,
  ]) assert.equal(pushEndpointAllowed(bad), null, String(bad).slice(0, 60));
});

for (const [kind, makeStore] of [["memory", () => new MemoryStore()], ["sqlite", () => sqliteStore().store]] as const) {
  test(`${kind}: approval push is pointer-only, TTL-bounded, and prunes 404/410`, async () => {
    const store: ControlPlaneStore = makeStore();
    await store.ensureBootstrap();
    await store.ensurePrincipal("prin_owner", "Owner", "human", "ten_default");
    const { env } = await vapidEnv();
    const ua = await subscriber();
    const statuses: Record<string, number> = { ok: 201, gone: 410, missing: 404, broken: 500 };
    for (const name of Object.keys(statuses)) {
      assert.equal(await store.owner.putPushSubscription({
        id: `psh_${name}_000000`, principal_id: "prin_owner", endpoint: `https://fcm.googleapis.com/fcm/send/${name}`,
        p256dh: ua.p256dh, auth: ua.authB64, created_at: new Date().toISOString(), consecutive_failures: 0,
      }), true);
    }
    const seen: Array<{ url: string; init: RequestInit }> = [];
    const fetcher = async (url: string, init: RequestInit) => {
      seen.push({ url, init });
      return new Response(null, { status: statuses[url.split("/").pop()!] });
    };
    const op = { operation_id: "op_push_1", principal: "prin_owner", expires_at: new Date(Date.now() + 120_000).toISOString() };
    assert.deepEqual(await sendApprovalPush(store, env, op, fetcher), { sent: 1, pruned: 2, failed: 1 });
    const left = await store.owner.listPushSubscriptions("prin_owner");
    assert.deepEqual(left.map((item) => item.endpoint.split("/").pop()).sort(), ["broken", "ok"]);
    assert.equal(left.find((item) => item.endpoint.endsWith("broken"))?.consecutive_failures, 1);
    assert.ok(left.find((item) => item.endpoint.endsWith("ok"))?.last_success_at);

    const sent = seen.find((item) => item.url.endsWith("/ok"))!;
    const headers = new Headers(sent.init.headers);
    assert.equal(sent.init.redirect, "manual");
    assert.equal(headers.get("content-encoding"), "aes128gcm");
    assert.ok(Number(headers.get("ttl")) > 0 && Number(headers.get("ttl")) <= 120, "TTL never outlives the approval");
    const topic = await approvalTopic(env, "op_push_1");
    assert.equal(headers.get("topic"), topic);
    assert.match(topic, /^apq-[A-Za-z0-9_-]{11}$/);
    assert.match(headers.get("authorization")!, /^vapid t=.+, k=/);
    const payload = JSON.parse(new TextDecoder().decode(await decrypt(sent.init.body as Uint8Array, ua.keys.privateKey, ua.publicKey, ua.auth)));
    assert.deepEqual(payload, { v: 1, kind: "approval_required", operation_id: "op_push_1", tag: topic }, "pointer only");

    seen.length = 0;
    await sendApprovalPush(store, env, { ...op, expires_at: new Date(Date.now() - 1000).toISOString() }, fetcher);
    await sendApprovalPush(store, { ...env, VAPID_PRIVATE_KEY: "" }, op, fetcher);
    assert.equal(seen.length, 0, "no push for an expired approval or without VAPID");
  });
}

test("an MCP device ask calls the approval hook exactly once", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const { access_token: token } = await store.issueTokens("client_push", "prin_dev", "ownmesh.read ownmesh.write");
  const deviceId = "dev_push_hook_01abcdef";
  const now = new Date().toISOString();
  await store.putDevice({
    id: deviceId, tenant_id: "ten_default", principal_id: "prin_dev", name: deviceId, hostname: deviceId, os: "test",
    arch: "test", agent_version: "test", protocol_version: "ownmesh.device/1.0", public_key: "ab".repeat(32),
    revoked: false, created_at: now, status: "active",
  });
  await store.putWorkspace({
    workspace_id: "ws_default", tenant_id: "ten_default", device_id: deviceId, owner_principal_id: "prin_dev", version: 1,
    active: true, local_generation: "wsg_00000000000000000000000000000001", created_at: now, updated_at: now,
  });
  const room = new DeviceRoomHarness(deviceId);
  const session = room.connect("agent");
  room.router.sessions.get(session)!.phase = "ready";
  room.router.sessions.get(session)!.remote_routing_enabled = true;
  const router = createHarnessRouter({
    inject: (_id, operation) => {
      const routed = room.router.injectOperation(operation);
      if (routed.status !== "routed_to_device") return routed;
      return {
        status: "routed_to_device",
        detail: { status: "approval_required", approval_required: true, operation_id: operation.payload.operation_id, approval_id: randomId("apr_") },
      };
    },
  });
  const calls: TrackedOperation[] = [];
  const response = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: `Bearer ${token}` },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "ownmesh_fs_write", arguments: { device_id: deviceId, workspace_id: "ws_default", path: "a.txt", content: "x", idempotency_key: "push1" } },
      }),
    }),
    store,
    new URL("https://cp.test/mcp"),
    router,
    { issuer: "https://cp.test", tracker: new OperationTracker(), onApprovalRequired: (op) => calls.push(op) },
  );
  const body = await response.json() as { result: { structuredContent: { status: string; operation_id: string } } };
  assert.equal(body.result.structuredContent.status, "approval_required");
  assert.equal(calls.length, 1);
  assert.equal(calls[0]!.operation_id, body.result.structuredContent.operation_id);
  assert.equal(calls[0]!.principal, "prin_dev");
});

async function signedInOwner(extraEnv: Record<string, unknown> = {}) {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  __setTestStore(store);
  const env = { ...(await ownerEnv()), ...extraEnv };
  const fetcher: Fetch = (request) => worker.fetch(request, env, ctx);
  const jar = new CookieJar();
  const authenticator = await SoftAuthenticator.create();
  const registered = await ceremony(fetcher, jar, authenticator, "/auth/passkey/register", "register", { owner_code: OWNER_CODE, return_to: "/approve" });
  assert.equal(registered.status, 200);
  return { store, env, fetcher, jar, authenticator };
}

test("subscribing needs a session, a configured server, and an allowlisted endpoint", async () => {
  const { env: vapid } = await vapidEnv();
  const { store, fetcher, jar } = await signedInOwner(vapid);
  try {
    const ua = await subscriber();
    const subscription = { endpoint: "https://fcm.googleapis.com/fcm/send/device1", keys: { p256dh: ua.p256dh, auth: ua.authB64 } };
    assert.equal((await postJson(fetcher, new CookieJar(), "/settings/push/subscribe", subscription)).status, 401);
    assert.equal((await postJson(fetcher, jar, "/settings/push/subscribe", { ...subscription, endpoint: "https://169.254.169.254/latest" })).status, 400);
    assert.equal((await postJson(fetcher, jar, "/settings/push/subscribe", { ...subscription, keys: { p256dh: "short", auth: "x" } })).status, 400);
    assert.equal((await postJson(fetcher, jar, "/settings/push/subscribe", subscription)).status, 200);
    assert.equal((await store.owner.listPushSubscriptions("prin_owner")).length, 1);
    assert.equal((await postJson(fetcher, jar, "/settings/push/unsubscribe", { endpoint: subscription.endpoint })).status, 200);
    assert.equal((await store.owner.listPushSubscriptions("prin_owner")).length, 0);
    const unconfigured = await worker.fetch(new Request(`${ISSUER}/settings/push/subscribe`, {
      method: "POST",
      headers: { origin: ISSUER, "content-type": "application/json", cookie: jar.header() },
      body: JSON.stringify(subscription),
    }), await ownerEnv(), ctx);
    assert.equal(unconfigured.status, 503);
  } finally {
    __setTestStore(null);
  }
});

test("the manifest and service worker open only /approve and never offer an approve action", async () => {
  const manifest = await worker.fetch(new Request(`${ISSUER}/manifest.webmanifest`), await ownerEnv(), ctx);
  assert.match(manifest.headers.get("content-type")!, /^application\/manifest\+json/);
  const app = await manifest.json() as Record<string, unknown>;
  assert.equal(app.display, "standalone");
  assert.equal(app.start_url, "/approve");
  const sw = await worker.fetch(new Request(`${ISSUER}/sw.js`), await ownerEnv(), ctx);
  assert.equal(sw.headers.get("content-security-policy"), "default-src 'none'; img-src 'self'; connect-src 'self'");
  const script = await sw.text();
  assert.match(script, /showNotification/);
  assert.doesNotMatch(script, /actions\s*:/, "NOTIF-INV-2: no approve button on the banner");
  assert.match(script, /target\.pathname !== "\/approve"/);
  const listeners = new Map<string, (event: unknown) => void>();
  runInNewContext(script, {
    self: {
      navigator: { language: "ja-JP" }, location: { origin: ISSUER },
      addEventListener: (name: string, handler: (event: unknown) => void) => listeners.set(name, handler),
    },
    URL, Response, fetch: async () => { throw new TypeError("offline"); },
  });
  let response: Promise<Response> | undefined;
  listeners.get("fetch")?.({
    request: { method: "GET", mode: "navigate", url: `${ISSUER}/approve?operation_id=op_x` },
    respondWith: (pending: Promise<Response>) => { response = pending; },
  });
  const offline = await response;
  assert.equal(offline?.status, 503);
  assert.equal(offline?.headers.get("cache-control"), "no-store");
  assert.match(await offline!.text(), /<html lang="ja">.*<a href="">再試行<\/a>/);
});

test("1-tap approval: session preview, fail-closed POST, inline passkey, then the decision", async () => {
  const { store, env, fetcher, jar, authenticator } = await signedInOwner();
  try {
    const deviceId = "dev_one_tap_01abcdef";
    const now = new Date().toISOString();
    await store.putDevice({
      id: deviceId, tenant_id: "ten_default", principal_id: "prin_owner", name: "Laptop", hostname: "laptop", os: "test",
      arch: "x64", agent_version: "1.0.0", protocol_version: "ownmesh.device/1.0", public_key: "pk", status: "active",
      revoked: false, created_at: now,
    });
    const op: McpOperationRecord = {
      operation_id: "op_one_tap", tenant_id: "ten_default", principal_id: "prin_owner", device_id: deviceId,
      tool: "ownmesh_fs_write", status: "approval_required", summary: "write a file", data: {}, truncated: false,
      next_cursor: null, approval_required: true, warnings: [], policy_authority: "ownmesh_device", payload_hash: "c".repeat(64),
      expires_at: new Date(Date.now() + 10 * 60_000).toISOString(), created_at: now, updated_at: now,
    };
    await store.putMcpOperation(op);
    const path = "/approve?operation_id=op_one_tap";

    const preview = jar.absorb(await fetcher(new Request(`${ISSUER}${path}`, { headers: { cookie: jar.header() } })));
    assert.equal(preview.status, 200, "an owner session opens the page without a login hop");
    const page = await preview.text();
    assert.match(page, /data-after="submit"/);
    assert.doesNotMatch(page, /data-fresh="1"/);
    assert.ok(page.includes(`"notificationTag":"${await approvalTopic(env, "op_one_tap")}"`));
    const tx = /name="transaction_id" value="([^"]+)"/.exec(page)![1]!;
    const csrf = /name="csrf_token" value="([^"]+)"/.exec(page)![1]!;
    const decide = (decision: string, extra = "") =>
      fetcher(new Request(`${ISSUER}${path}`, {
        method: "POST",
        headers: { origin: ISSUER, cookie: jar.header(), "content-type": "application/x-www-form-urlencoded" },
        body: `decision=${decision}&transaction_id=${tx}&csrf_token=${csrf}&operation_id=op_one_tap${extra}`,
      }));

    const blocked = await decide("approve");
    assert.equal(blocked.status, 401, "POST stays fail-closed without presence");

    const stepped = await ceremony(fetcher, jar, authenticator, "/auth/passkey", "authenticate", { return_to: path });
    assert.equal(stepped.status, 200);
    assert.ok(jar.get("__Host-ownmesh_presence"));

    const swapped = await fetcher(new Request(`${ISSUER}${path}`, {
      method: "POST",
      headers: { origin: ISSUER, cookie: jar.header(), "content-type": "application/x-www-form-urlencoded" },
      body: `decision=approve&transaction_id=${tx}&csrf_token=${csrf}&operation_id=op_other`,
    }));
    assert.equal(swapped.status, 400, "#327: the body cannot retarget presence to another operation");

    const decided = jar.absorb(await decide("approve"));
    assert.equal(jar.get("__Host-ownmesh_presence"), undefined, "the decision spends presence");
    // The decision cleared presence, CSRF, and the one-time transaction and reached
    // device delivery; unit tests bind no DEVICE_ROOM, so delivery stays retryable.
    const delivery = await decided.json() as { error: string; operation_id: string; route: { detail: { error: string } } };
    assert.equal(decided.status, 503);
    assert.equal(delivery.error, "delivery_failed");
    assert.equal(delivery.operation_id, "op_one_tap");
    assert.equal(delivery.route.detail.error, "device_room_unbound");
  } finally {
    __setTestStore(null);
  }
});
