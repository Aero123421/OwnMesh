import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";
import { CookieJar, ISSUER, OWNER_CODE, SoftAuthenticator, ceremony, ownerEnv, type Fetch } from "./__tests__/owner-harness.ts";
import { assetPath } from "./auth-assets.ts";
import { AUTH_CLIENT_JS } from "./auth-client-js.ts";
import { AUTH_CSS } from "./auth-css.ts";
import { AUTH_LOCALES, authMessages } from "./auth-i18n.ts";
import worker, { __setTestStore } from "./index.ts";
import { handleApprove } from "./mcp.ts";
import { MemoryStore, type McpOperationRecord } from "./store.ts";

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const DEVICE_ID = "dev_ui_security_01abcdef";
const LOOPBACK_CALLBACK = "http://127.0.0.1:53127/callback";

function pendingOp(id: string, summary: string, hash: string): McpOperationRecord {
  const now = new Date().toISOString();
  return {
    operation_id: id,
    tenant_id: "ten_default",
    principal_id: "prin_owner",
    device_id: DEVICE_ID,
    tool: "ownmesh_fs_write",
    status: "approval_required",
    summary,
    data: { tool: "ownmesh_fs_write" },
    truncated: false,
    next_cursor: null,
    approval_required: true,
    warnings: [],
    policy_authority: "ownmesh_device",
    payload_hash: hash,
    workspace_id: "ws_ui",
    expires_at: new Date(Date.now() + 10 * 60_000).toISOString(),
    action: { capability: "fs.write", path: "<img src=x onerror=alert(1)>" },
    created_at: now,
    updated_at: now,
  };
}

/** A signed-in owner with two pending approvals whose AI text tries markup and BiDi tricks. */
async function ownerWorld() {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  __setTestStore(store);
  const env = await ownerEnv();
  const fetcher: Fetch = (request) => worker.fetch(request, env, ctx);
  const jar = new CookieJar();
  const authenticator = await SoftAuthenticator.create();
  const registered = await ceremony(fetcher, jar, authenticator, "/auth/passkey/register", "register", {
    owner_code: OWNER_CODE,
    return_to: "/settings/passkeys",
  });
  assert.equal(registered.status, 200);
  await store.putDevice({
    id: DEVICE_ID, tenant_id: "ten_default", principal_id: "prin_owner", name: "Studio‮gnp.exe", hostname: "studio",
    os: "test", arch: "x64", agent_version: "1.0.0", protocol_version: "ownmesh.device/1.0", public_key: "pk",
    status: "active", revoked: false, created_at: new Date().toISOString(),
  });
  await store.putMcpOperation(pendingOp("op_ui_alpha", "<script>alert(1)</script> rm -rf ‮fdp.exe", "a".repeat(64)));
  await store.putMcpOperation(pendingOp("op_ui_beta", "second", "b".repeat(64)));
  await store.putClient({
    client_id: "client_ui_xss", tenant_id: "ten_default", client_name: "<img src=x onerror=alert(1)>‮evil",
    redirect_uris: [LOOPBACK_CALLBACK], created_at: new Date().toISOString(),
  });
  const page = async (path: string, from = jar, headers: Record<string, string> = {}) =>
    from.absorb(await fetcher(new Request(`${ISSUER}${path}`, { headers: { cookie: from.header(), ...headers } })));
  return { store, env, fetcher, jar, authenticator, page };
}

function authorizePath(clientId: string, redirect: string): string {
  const query = new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: redirect, code_challenge: "challenge",
    code_challenge_method: "S256", scope: "ownmesh.read offline_access", state: "s", resource: `${ISSUER}/mcp`,
  });
  return `/oauth/authorize?${query}`;
}

const STATIC_CSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const SCRIPT = "; script-src 'self'";
const PASSKEY = `${SCRIPT}; connect-src 'self'`;
const PWA = "; manifest-src 'self'; worker-src 'self'";

/** Headers and markup rules every HTML response obeys. */
async function assertHardened(response: Response, csp: string, label: string): Promise<string> {
  assert.equal(response.headers.get("content-security-policy"), csp, `${label} CSP`);
  assert.equal(response.headers.get("cross-origin-opener-policy"), "same-origin", label);
  assert.equal(response.headers.get("cross-origin-resource-policy"), "same-origin", label);
  assert.equal(response.headers.get("x-frame-options"), "DENY", label);
  assert.equal(response.headers.get("x-content-type-options"), "nosniff", label);
  assert.equal(response.headers.get("cache-control"), "no-store, no-cache", label);
  const policy = response.headers.get("permissions-policy") || "";
  assert.match(policy, /camera=\(\)/, label);
  assert.doesNotMatch(policy, /publickey-credentials|clipboard-write/, `${label} keeps passkeys and copy working`);
  const body = await response.text();
  assert.match(body, /^<!doctype html>\n<html lang="(en-US|ja-JP|zh-Hans|ru-RU)">/, label);
  assert.doesNotMatch(body, /unsafe-inline|<style|\sstyle=|data:|javascript:/i, `${label} inline style or data URI`);
  for (const tag of body.match(/<script[^>]*>/g) ?? []) {
    assert.ok(/type="application\/json"/.test(tag) || /src="\/assets\/passkey\.[0-9a-f]{16}\.js"/.test(tag), `${label} inline script: ${tag}`);
  }
  if (!csp.includes("script-src")) assert.doesNotMatch(body, /<script/, `${label} runs no script`);
  return body;
}

test("every HTML route sends a least-privilege CSP and isolation headers", async () => {
  const { page, fetcher, jar, authenticator } = await ownerWorld();
  try {
    await assertHardened(await page("/login", new CookieJar()), STATIC_CSP + PASSKEY, "/login");
    await assertHardened(await page("/recover", new CookieJar()), STATIC_CSP + PASSKEY, "/recover");
    await assertHardened(await page("/settings/passkeys"), STATIC_CSP + PASSKEY + PWA, "/settings/passkeys");
    await assertHardened(await page("/approve"), STATIC_CSP + SCRIPT + PWA, "/approve inbox");
    await assertHardened(await page("/approve?operation_id=op_ui_alpha"), STATIC_CSP + PASSKEY + PWA, "/approve single");
    await assertHardened(await page("/connect/chatgpt"), STATIC_CSP + SCRIPT, "/connect/chatgpt");
    await assertHardened(await page("/oauth/device"), STATIC_CSP, "/oauth/device");
    await assertHardened(await page("/oauth/device?user_code=XXXX"), STATIC_CSP, "/oauth/device bad code");
    const consent = await page(authorizePath("client_ui_xss", LOOPBACK_CALLBACK));
    await assertHardened(consent, STATIC_CSP.replace("form-action 'self'", "form-action 'self' http://127.0.0.1:53127"), "consent");

    const batchJar = new CookieJar();
    const signed = await ceremony(fetcher, batchJar, authenticator, "/auth/passkey", "authenticate", {
      return_to: "/approve?ids=op_ui_alpha&ids=op_ui_beta",
    });
    assert.equal(signed.status, 200);
    await assertHardened(await page("/approve?ids=op_ui_alpha&ids=op_ui_beta", batchJar), STATIC_CSP, "/approve batch");
    assert.ok(jar.get("__Host-ownmesh_owner"));
  } finally {
    __setTestStore(null);
  }
});

test("the storage outage page carries the same hardened shell", async () => {
  const store = new MemoryStore();
  store.getClient = async () => {
    throw new Error("D1_ERROR: simulated outage; internal detail");
  };
  __setTestStore(store);
  const quiet = console.error;
  console.error = () => {};
  try {
    const response = await worker.fetch(
      new Request(`http://127.0.0.1${authorizePath("client_missing", "https://chatgpt.com/connector_platform_oauth_redirect").replace(encodeURIComponent(`${ISSUER}/mcp`), encodeURIComponent("http://127.0.0.1/mcp"))}`, {
        headers: { accept: "text/html", "accept-language": "ja" },
      }),
      { OWNMESH_DEV_AUTH_BYPASS: "true", OAUTH_ISSUER: "http://127.0.0.1" },
      ctx,
    );
    assert.equal(response.status, 503);
    assert.equal(response.headers.get("retry-after"), "60");
    const body = await assertHardened(response, STATIC_CSP, "503");
    assert.match(body, /<html lang="ja-JP">/);
    assert.match(body, new RegExp(authMessages("ja-JP").unavailable.heading));
    assert.doesNotMatch(body, /internal detail|client_missing/);
  } finally {
    console.error = quiet;
    __setTestStore(null);
  }
});

test("untrusted text is escaped, and hidden characters are shown or stripped", async () => {
  const { page } = await ownerWorld();
  try {
    const single = await (await page("/approve?operation_id=op_ui_alpha")).text();
    assert.ok(!single.includes("<script>alert(1)</script>"));
    assert.ok(!single.includes("<img src=x"));
    assert.match(single, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
    assert.match(single, /\\u\{202E\}fdp\.exe/, "Zone 2 reveals the BiDi override instead of obeying it");
    assert.ok(!single.includes("‮"), "no raw BiDi control reaches the page");
    assert.match(single, /Studio\\u\{202E\}gnp\.exe/, "Zone 1 reveals the override from the device name");

    const consent = await (await page(authorizePath("client_ui_xss", LOOPBACK_CALLBACK))).text();
    assert.ok(!consent.includes("<img src=x"));
    assert.ok(!consent.includes("‮"));
    assert.match(consent, /&lt;img src=x onerror=alert\(1\)&gt;/);
    assert.match(consent, /<p class="origin">127\.0\.0\.1:53127<\/p>/, "the return origin leads the page");
    assert.match(consent, /<h1 id="page-title">Review this connection request<\/h1>/, "the self-reported name is not the heading");
  } finally {
    __setTestStore(null);
  }
});

test("/approve separates verified facts from AI text and never pre-selects operations", async () => {
  const { page, fetcher, authenticator } = await ownerWorld();
  try {
    const inbox = await (await page("/approve")).text();
    assert.match(inbox, /<fieldset class="ops"><legend>Operations waiting for approval<\/legend>/);
    assert.match(inbox, /href="\/approve\?operation_id=op_ui_alpha"/);
    assert.match(inbox, /<details><summary>Deny all pending<\/summary>/);
    assert.match(inbox, /Deny the 2 pending operations listed above\?/);
    assert.match(inbox, /<main id="main" tabindex="-1">/);
    assert.match(inbox, /"approvalApp":true/);
    const icon = /rel="apple-touch-icon"[^>]+href="([^"]+)"/.exec(inbox)?.[1];
    assert.ok(icon);
    const iconResponse = await fetcher(new Request(ISSUER + icon));
    assert.equal(iconResponse.headers.get("content-type"), "image/png");
    const boxes = inbox.match(/<input type="checkbox"[^>]*>/g) ?? [];
    assert.equal(boxes.length, 2);
    assert.ok(boxes.every((box) => !/\schecked/.test(box)), "checkboxes start unchecked");

    const single = await (await page("/approve?operation_id=op_ui_alpha")).text();
    const verified = single.slice(single.indexOf("zone-verified"), single.indexOf("zone-untrusted"));
    assert.match(verified, /risk risk-medium/);
    assert.match(verified, /a{64}/, "payload SHA-256 is a verified fact");
    assert.match(verified, /ws_ui/);
    assert.doesNotMatch(verified, /alert\(1\)/, "AI text stays out of Zone 1");
    assert.match(single, /<details><summary>Raw action JSON/);
    assert.match(single, /<pre tabindex="0">/);

    const jar = new CookieJar();
    await ceremony(fetcher, jar, authenticator, "/auth/passkey", "authenticate", { return_to: "/approve?ids=op_ui_alpha&ids=op_ui_beta" });
    const batch = await (await page("/approve?ids=op_ui_alpha&ids=op_ui_beta", jar)).text();
    assert.equal(batch.match(/class="zone zone-verified"/g)?.length, 2);
    assert.equal(batch.match(/class="zone zone-untrusted"/g)?.length, 2);
    assert.match(batch, /b{64}/, "every batch item shows its payload hash");
  } finally {
    __setTestStore(null);
  }
});

test("pages render in all four locales", async () => {
  const { page } = await ownerWorld();
  try {
    for (const locale of AUTH_LOCALES) {
      const t = authMessages(locale);
      const query = `?ui_locales=${locale}`;
      const cases: Array<[string, string]> = [
        [`/login${query}`, t.login.title],
        [`/recover${query}`, t.recover.heading],
        [`/settings/passkeys${query}`, t.settings.heading],
        [`/approve${query}`, t.approve.listHeading],
        [`/connect/chatgpt${query}`, t.connect.heading],
        [`/oauth/device${query}`, t.device.entryHeading],
      ];
      for (const [path, expected] of cases) {
        const body = await (await page(path, path.startsWith("/login") || path.startsWith("/recover") ? new CookieJar() : undefined)).text();
        assert.match(body, new RegExp(`<html lang="${locale}">`), `${locale} ${path}`);
        assert.ok(body.includes(expected), `${locale} ${path} shows ${expected}`);
      }
    }
  } finally {
    __setTestStore(null);
  }
});

test("built-in assets are content-addressed, immutable, and revalidate", async () => {
  const fetchAsset = (path: string, init: RequestInit = {}) =>
    worker.fetch(new Request(`${ISSUER}${path}`, init), { OAUTH_ISSUER: ISSUER }, ctx);
  for (const name of ["auth.css", "passkey.js", "wordmark.svg"] as const) {
    const path = assetPath(name);
    const response = await fetchAsset(path);
    assert.equal(response.status, 200, path);
    assert.equal(response.headers.get("cache-control"), "public, max-age=31536000, immutable");
    assert.equal(response.headers.get("cross-origin-resource-policy"), "same-origin");
    const etag = response.headers.get("etag")!;
    assert.match(etag, /^"[0-9a-f]{16}"$/);
    const revalidated = await fetchAsset(path, { headers: { "if-none-match": etag } });
    assert.equal(revalidated.status, 304);
    assert.equal(await revalidated.text(), "");
  }
  assert.equal((await fetchAsset(assetPath("wordmark.svg"))).headers.get("content-security-policy"), "default-src 'none'; sandbox");
  assert.ok((await (await fetchAsset(assetPath("wordmark.svg"))).text()).length < 1024, "the brand mark stays under 1 KB");
  assert.equal((await fetchAsset("/assets/auth.0000000000000000.css")).status, 404);
  assert.equal((await fetchAsset(assetPath("auth.css"), { method: "POST" })).status, 405);
});

test("color tokens meet WCAG 2.1 AA in light and dark schemes", () => {
  const luminance = (hex: string) => {
    const [r, g, b] = [1, 3, 5].map((i) => {
      const c = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
  };
  const ratio = (a: string, b: string) => {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi! + 0.05) / (lo! + 0.05);
  };
  const dark = AUTH_CSS.indexOf("@media (prefers-color-scheme: dark)");
  for (const block of [AUTH_CSS.slice(0, dark), AUTH_CSS.slice(dark)]) {
    const token = Object.fromEntries([...block.matchAll(/--([a-z0-9-]+):\s*(#[0-9a-f]{6});/gi)].map((m) => [m[1]!, m[2]!]));
    for (const surface of ["bg", "surface", "surface-2"]) {
      for (const text of ["text", "muted", "accent", "danger", "ok", "risk-critical", "risk-high", "risk-medium", "risk-low"]) {
        assert.ok(ratio(token[text]!, token[surface]!) >= 4.8, `--${text} on --${surface}`);
      }
      assert.ok(ratio(token.border!, token[surface]!) >= 3.5, `--border on --${surface}`);
      assert.ok(ratio(token.focus!, token[surface]!) >= 3, `--focus on --${surface}`);
    }
    assert.ok(ratio(token["on-accent"]!, token.accent!) >= 4.5);
    assert.ok(ratio(token["on-danger"]!, token.danger!) >= 4.5);
  }
  assert.match(AUTH_CSS, /:focus-visible \{ outline:/);
  assert.match(AUTH_CSS, /@media \(forced-colors: active\)/);
  assert.match(AUTH_CSS, /input:not\(\[type="checkbox"\]\)/, "full-width input styles never hit checkboxes");
});

test("the page script stays free of eval-like sinks and validates redirects", () => {
  assert.doesNotMatch(AUTH_CLIENT_JS, /`|\$\{|console\.|eval\(|new Function|innerHTML|outerHTML|document\.write/);
  assert.match(AUTH_CLIENT_JS, /const safeRedirect = /);
  assert.match(AUTH_CLIENT_JS, /location\.assign\(safeRedirect\(/);
  assert.match(AUTH_CLIENT_JS, /NotAllowedError/);
  assert.match(AUTH_CLIENT_JS, /getNotifications\(\{ tag \}\)/);
});

test("the shipped page script and service worker parse as JavaScript", async () => {
  assert.doesNotThrow(() => new vm.Script(AUTH_CLIENT_JS, { filename: "passkey.js" }));
  const sw = await worker.fetch(new Request(`${ISSUER}/sw.js`), { OAUTH_ISSUER: ISSUER }, ctx);
  const source = await sw.text();
  assert.match(source, /icon: "\/assets\/wordmark\.[0-9a-f]{16}\.svg"/);
  assert.doesNotThrow(() => new vm.Script(source, { filename: "sw.js" }));
});

test("/approve bounds and types its decision body", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const post = (body: string, type: string) => handleApprove(new Request(`${ISSUER}/approve?operation_id=op_a`, {
    method: "POST",
    headers: { "content-type": type },
    body,
  }), store, { principal: { id: "prin_dev", tenant_id: "ten_default" } });
  assert.equal((await post(`decision=approve&pad=${"a".repeat(70_000)}`, "application/x-www-form-urlencoded")).status, 413);
  assert.equal((await post("{not json", "application/json")).status, 400);
  assert.equal((await post("decision=approve", "multipart/form-data; boundary=x")).status, 415);
});

test("browser approval and owner errors include localized recovery links, while API errors stay JSON", async () => {
  const env = await ownerEnv();
  __setTestStore(new MemoryStore());
  try {
    for (const path of ["/approve?operation_id=bad!id", "/login", "/auth/passkey/verify"]) {
      const request = (accept: string) => new Request(ISSUER + path, {
        method: path === "/login" ? "POST" : "GET",
        headers: { accept, "accept-language": "ja;q=0.2, ru;q=0.9" },
      });
      const html = await worker.fetch(request("text/html,application/json;q=0.5"), env, ctx);
      const api = await worker.fetch(request("application/json"), env, ctx);
      assert.equal(html.status, api.status);
      assert.ok(html.status >= 400);
      assert.match(html.headers.get("content-type") ?? "", /^text\/html/);
      const text = await html.text();
      assert.match(text, /<html lang="ru-RU">/);
      assert.match(text, /href="\/approve"/);
      assert.match(text, /href="\/settings\/passkeys"/);
      assert.match(api.headers.get("content-type") ?? "", /^application\/json/);
    }
  } finally {
    __setTestStore(null);
  }
});
