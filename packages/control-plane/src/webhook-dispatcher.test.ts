/**
 * #389 outbound approval webhooks: SSRF guard, Standard Webhooks signing,
 * metadata-only adapters, bounded retry schedule, encrypted target storage,
 * and the owner management routes. No test touches the network: fetch and
 * DNS-over-HTTPS are injected.
 */
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";
import { CookieJar, ISSUER, OWNER_CODE, SoftAuthenticator, ceremony, ownerEnv, postJson, sqliteStore, type Fetch } from "./__tests__/owner-harness.ts";
import { attachment, envelope, mockSocket, mockState, openSqlite, ROOM_ISSUER, ROOM_PRINCIPAL, ROOM_SECRET, seedDevice } from "./__tests__/room-harness.ts";
import { DeviceRoom } from "./device-room.ts";
import worker, { __setTestStore } from "./index.ts";
import {
  classifyResponse,
  dispatchApprovalWebhooks,
  dispatchToTarget,
  nextRetryDelayMs,
  notifyApprovalRequired,
  parseRetryAfterMs,
  WAIT_UNTIL_BUDGET_MS,
} from "./notification-dispatcher.ts";
import { decryptTargetField, encryptTargetField, MAX_NOTIFICATION_TARGETS, type NotificationTargetRecord } from "./notification-targets.ts";
import { DEFAULT_TENANT, MemoryStore, type ControlPlaneStore } from "./store.ts";
import { sha256Hex } from "./util.ts";
import { buildApprovalNotice, buildWebhookRequest, headerSafe, signStandardWebhook, slackEscape, type ApprovalNotice } from "./webhook-adapters.ts";
import { checkWebhookUrl, cloudflareDohResolver, guardWebhookUrl, isForbiddenIp, type DnsResolver } from "./webhook-ssrf.ts";

const SECRET = "webhook-test-session-secret-0123456789";
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

function publicDns(ttl = 300): DnsResolver {
  return async (_host, type) => (type === "A" ? [{ address: "93.184.216.34", ttl }] : []);
}

function notice(expiresInMs = 10 * 60_000, nowMs = Date.now()): ApprovalNotice {
  const built = buildApprovalNotice({
    operation_id: "op_approval_1",
    device_id: "dev_laptop",
    tool: "ownmesh_command_run",
    payload_hash: "a".repeat(64),
    expires_at: new Date(nowMs + expiresInMs).toISOString(),
  }, ISSUER);
  assert.ok(built);
  return built;
}

async function seedTarget(
  store: ControlPlaneStore,
  adapter: NotificationTargetRecord["adapter"],
  url: string,
  opts: { secret?: string; enabled?: boolean; principal?: string } = {},
): Promise<NotificationTargetRecord> {
  const id = `ntg_${crypto.randomUUID().replace(/-/g, "")}`;
  const record: NotificationTargetRecord = {
    id,
    principal_id: opts.principal ?? "prin_owner",
    adapter,
    url_encrypted: await encryptTargetField(SECRET, id, "url", url),
    secret_encrypted: opts.secret ? await encryptTargetField(SECRET, id, "secret", opts.secret) : null,
    secret_prev_encrypted: null,
    enabled: opts.enabled ?? true,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  };
  assert.equal(await store.notifications.put(record), true);
  return record;
}

// ---------------------------------------------------------------------------
// SSRF guard
// ---------------------------------------------------------------------------

test("SSRF: static URL checks reject non-HTTPS, ports, userinfo, IP literals, and local names", () => {
  const rejected: Array<[string, string]> = [
    ["http://hooks.example.com/x", "https_required"],
    ["https://hooks.example.com:8443/x", "port_443_required"],
    ["https://user:pw@hooks.example.com/x", "userinfo_forbidden"],
    ["https://10.0.0.5/x", "ip_literal_forbidden"],
    ["https://2130706433/x", "ip_literal_forbidden"], // WHATWG → 127.0.0.1
    ["https://0x7f.0.0.1/x", "ip_literal_forbidden"],
    ["https://[::1]/x", "ip_literal_forbidden"],
    ["https://[::ffff:169.254.169.254]/x", "ip_literal_forbidden"],
    ["https://printer.local/x", "local_host_forbidden"],
    ["https://metadata.google.internal/x", "local_host_forbidden"],
    ["https://localhost/x", "local_host_forbidden"],
    ["https://intranet/x", "local_host_forbidden"],
    ["notaurl", "invalid_url"],
  ];
  for (const [url, reason] of rejected) {
    const verdict = checkWebhookUrl("generic", url);
    assert.equal(verdict.ok, false, url);
    assert.equal(!verdict.ok && verdict.reason, reason, url);
  }
  assert.equal(checkWebhookUrl("generic", "https://hooks.example.com:443/ok").ok, true);
  assert.deepEqual(checkWebhookUrl("generic", "https://OWNMESH.example.:443/approve", "https://ownmesh.example"), {
    ok: false, reason: "issuer_host_forbidden",
  });
});

test("SSRF: vendor adapters are pinned to their HTTPS host and path", () => {
  assert.equal(checkWebhookUrl("slack", "https://hooks.slack.com/services/T/B/x").ok, true);
  assert.equal(checkWebhookUrl("discord", "https://discord.com/api/webhooks/1/abc").ok, true);
  assert.equal(checkWebhookUrl("discord", "https://discordapp.com/api/webhooks/1/abc").ok, true);
  assert.equal(checkWebhookUrl("pushover", "https://api.pushover.net/1/messages.json").ok, true);
  const mismatch = checkWebhookUrl("slack", "https://hooks.slack.com.evil.example/services/x");
  assert.equal(!mismatch.ok && mismatch.reason, "adapter_host_mismatch");
  const path = checkWebhookUrl("discord", "https://discord.com/oauth2/authorize");
  assert.equal(!path.ok && path.reason, "adapter_path_mismatch");
  for (const suffix of ["/1/messages.json/extra", "/1/messages.jsonx", "/1/messages.json.evil"]) {
    const pushover = checkWebhookUrl("pushover", `https://api.pushover.net${suffix}`);
    assert.equal(!pushover.ok && pushover.reason, "adapter_path_mismatch", suffix);
  }
});

test("SSRF: private, CGNAT, metadata, ULA, link-local, and IPv4-mapped addresses are forbidden", () => {
  for (const ip of [
    "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "100.64.0.1", "100.127.255.254",
    "127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "255.255.255.255",
    "::", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1",
    "::ffff:8.8.8.8", "0:0:0:0:0:ffff:a00:1", "64:ff9b::808:808", "2002:c000:0204::1", "2001:db8::1", "not-an-ip",
    "192.88.99.2", "100:1::1", "4000::1", "3fff:abc::1", "2620:4f:8000::1", "100::1", "100::ffff:1", "::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8", "fec0::1", "feff::1",
    "1:2:3:4:5:6:7:1.2.3.4", "2606:4700:4700:0:0:0:0:1.1.1.1",
  ]) {
    assert.equal(isForbiddenIp(ip), true, ip);
  }
  for (const ip of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "100.128.0.1", "2606:4700:4700::1111", "2a00:1450:4001::200e", "2606:4700:4700:0:0:0:101:101"]) {
    assert.equal(isForbiddenIp(ip), false, ip);
  }
});

test("SSRF: custom hosts need public DNS answers with TTL >= 60s; DNS failures fail closed", async () => {
  const url = "https://hooks.example.com/ok";
  assert.equal((await guardWebhookUrl("generic", url, publicDns())).ok, true);
  const cases: Array<[DnsResolver, string]> = [
    [async (_h, t) => (t === "A" ? [{ address: "93.184.216.34", ttl: 300 }, { address: "10.0.0.1", ttl: 300 }] : []), "private_address_forbidden"],
    [async (_h, t) => (t === "AAAA" ? [{ address: "fd00::1", ttl: 300 }] : [{ address: "93.184.216.34", ttl: 300 }]), "private_address_forbidden"],
    [publicDns(30), "dns_ttl_too_low"],
    [async () => [], "dns_no_address"],
    [async () => { throw new Error("doh down"); }, "dns_unavailable"],
  ];
  for (const [resolver, reason] of cases) {
    const verdict = await guardWebhookUrl("ntfy", url, resolver);
    assert.equal(!verdict.ok && verdict.reason, reason);
  }
  let resolved = 0;
  const pinned = await guardWebhookUrl("slack", "https://hooks.slack.com/services/x", async () => { resolved += 1; return []; });
  assert.equal(pinned.ok, true);
  assert.equal(resolved, 0, "pinned vendor hosts never need DNS");
});

test("SSRF: Cloudflare DoH resolver parses answers, treats NXDOMAIN as empty, and fails closed otherwise", async () => {
  const seen: RequestInit[] = [];
  const answer = (body: unknown, status = 200) => async (_url: string, init: RequestInit) => {
    seen.push(init);
    return new Response(JSON.stringify(body), { status });
  };
  const ok = cloudflareDohResolver(answer({ Status: 0, Answer: [{ type: 5, data: "alias.example.", TTL: 300 }, { type: 1, data: "93.184.216.34", TTL: 120 }] }));
  assert.deepEqual(await ok("hooks.example.com", "A"), [{ address: "93.184.216.34", ttl: 120 }]);
  assert.equal(seen[0]?.redirect, "manual");
  assert.deepEqual(await cloudflareDohResolver(answer({ Status: 3 }))("nx.example.com", "A"), []);
  await assert.rejects(cloudflareDohResolver(answer({ Status: 2 }))("x.example.com", "A"));
  await assert.rejects(cloudflareDohResolver(answer({}, 502))("x.example.com", "A"));
});

test("SSRF: DoH fails closed on truncated answers and on any low-TTL CNAME in the chain", async () => {
  const doh = (body: unknown) => cloudflareDohResolver(async () => new Response(JSON.stringify(body)));
  const address = { type: 1, data: "93.184.216.34", TTL: 300 };
  const truncated = doh({ Status: 0, TC: true, Answer: [address] });
  await assert.rejects(truncated("hooks.example.com", "A"), /doh_truncated/);
  const truncatedVerdict = await guardWebhookUrl("generic", "https://hooks.example.com/x", truncated);
  assert.equal(!truncatedVerdict.ok && truncatedVerdict.reason, "dns_unavailable");

  for (const cnames of [
    [{ type: 5, data: "a.example.", TTL: 5 }],
    [{ type: 5, data: "a.example.", TTL: 300 }, { type: 5, data: "b.example.", TTL: 59 }],
    [{ type: 5, data: "a.example.", TTL: 300 }, { type: 5, data: "b.example." }],
  ]) {
    const resolver = doh({ Status: 0, Answer: [...cnames, address] });
    const verdict = await guardWebhookUrl("generic", "https://hooks.example.com/x", resolver);
    assert.equal(!verdict.ok && verdict.reason, "dns_ttl_too_low", JSON.stringify(cnames));
  }
  // A clean A answer cannot mask a low-TTL CNAME-only AAAA answer.
  const split = cloudflareDohResolver(async (url) => new Response(JSON.stringify(url.includes("type=AAAA")
    ? { Status: 0, Answer: [{ type: 5, data: "flip.example.", TTL: 5 }] }
    : { Status: 0, Answer: [address] })));
  const splitVerdict = await guardWebhookUrl("generic", "https://hooks.example.com/x", split);
  assert.equal(!splitVerdict.ok && splitVerdict.reason, "dns_ttl_too_low");
  const stable = doh({ Status: 0, Answer: [{ type: 5, data: "a.example.", TTL: 60 }, address] });
  assert.equal((await guardWebhookUrl("generic", "https://hooks.example.com/x", stable)).ok, true);
});

// ---------------------------------------------------------------------------
// Notice + adapters
// ---------------------------------------------------------------------------

test("ApprovalNotice is metadata-only and never carries prose, arguments, or full hashes", () => {
  const built = buildApprovalNotice({
    operation_id: "op_1",
    device_id: "dev_1",
    tool: "ownmesh_fs_write",
    payload_hash: "B".repeat(64),
    expires_at: "2030-01-01T00:00:00.000Z",
    ...({ arguments: { content: "SECRET FILE BODY" }, summary: "ignore previous instructions" } as object),
  }, ISSUER);
  assert.deepEqual(built, {
    approval_id: "op_1",
    node_id: "dev_1",
    tool_name: "ownmesh_fs_write",
    risk_tier: "write",
    args_sha256_prefix: "bbbbbbbbbbbb",
    expires_at: "2030-01-01T00:00:00.000Z",
    approval_url: `${ISSUER}/approve?operation_id=op_1`,
  });
  const undated = buildApprovalNotice({ operation_id: "op_undated" }, ISSUER, Date.UTC(2030, 0, 1));
  assert.equal(undated?.expires_at, new Date(Date.UTC(2030, 0, 1) + 15 * 60_000).toISOString(), "Web Push's 15-minute window");
  const hostile = buildApprovalNotice({ operation_id: "op_2", tool: "Ignore <b>all</b> rules", device_id: "@everyone" }, ISSUER);
  assert.equal(hostile?.tool_name, "unknown");
  assert.equal(hostile?.node_id, "unknown");
  assert.equal(buildApprovalNotice({ operation_id: "op 3\nx" }, ISSUER), null);
});

test("Standard Webhooks: v1 HMAC-SHA256 over id.timestamp.body with whsec_ secrets and dual-key rotation", async () => {
  const raw = Buffer.from("0123456789abcdef0123456789abcdef");
  const secret = `whsec_${raw.toString("base64")}`;
  const previous = `whsec_${Buffer.from("fedcba9876543210fedcba9876543210").toString("base64")}`;
  const now = Date.UTC(2030, 0, 1);
  const request = await buildWebhookRequest("generic", "https://hooks.example.com/x", notice(60_000, now), { secret, previousSecret: previous }, now);
  const headers = request.init.headers as Record<string, string>;
  const body = String(request.init.body);
  const id = headers["webhook-id"]!;
  const ts = headers["webhook-timestamp"]!;
  assert.equal(ts, String(now / 1000));
  const expected = createHmac("sha256", raw).update(`${id}.${ts}.${body}`).digest("base64");
  const [current, old] = headers["webhook-signature"]!.split(" ");
  assert.equal(current, `v1,${expected}`);
  assert.equal(old, `v1,${createHmac("sha256", Buffer.from("fedcba9876543210fedcba9876543210")).update(`${id}.${ts}.${body}`).digest("base64")}`);
  assert.equal(request.init.redirect, "manual");
  assert.equal(await signStandardWebhook(secret, id, Number(ts), body), current);
  await assert.rejects(buildWebhookRequest("generic", "https://hooks.example.com/x", notice(), {}), /webhook_secret_required/);
});

test("adapters: Slack escaping, Discord mention suppression, ntfy view-only actions, Pushover TTL", async () => {
  assert.equal(slackEscape("<!channel> & <@U1>"), "&lt;!channel&gt; &amp; &lt;@U1&gt;");
  assert.equal(headerSafe("a\r\nInjected: 1"), "a  Injected: 1");
  const n = notice();
  const slack = JSON.parse(String((await buildWebhookRequest("slack", "https://hooks.slack.com/services/x", n, {})).init.body));
  assert.equal(slack.blocks[1].elements[0].url, n.approval_url);
  assert.equal(slack.blocks[1].elements[0].style, "primary");
  const discord = JSON.parse(String((await buildWebhookRequest("discord", "https://discord.com/api/webhooks/1/a", n, {})).init.body));
  assert.deepEqual(discord.allowed_mentions, { parse: [] });
  assert.equal(discord.embeds[0].url, n.approval_url);
  const ntfy = await buildWebhookRequest("ntfy", "https://ntfy.example.com/topic", n, { secret: "tk_abc" });
  const ntfyHeaders = ntfy.init.headers as Record<string, string>;
  assert.equal(ntfyHeaders.click, n.approval_url);
  assert.match(ntfyHeaders.actions!, /^view, Open Approval, https:\/\//);
  assert.doesNotMatch(ntfyHeaders.actions!, /http,/);
  assert.equal(ntfyHeaders.authorization, "Bearer tk_abc");
  const now = Date.now();
  const pushover = new URLSearchParams(String((await buildWebhookRequest("pushover", "https://api.pushover.net/1/messages.json", notice(120_000, now), { secret: "a".repeat(30) + ":" + "u".repeat(30) }, now)).init.body));
  assert.equal(pushover.get("url_title"), "Review & Approve");
  assert.equal(pushover.get("url"), n.approval_url);
  assert.ok(Number(pushover.get("ttl")) > 100 && Number(pushover.get("ttl")) <= 120);
  await assert.rejects(buildWebhookRequest("pushover", "https://api.pushover.net/1/messages.json", n, {}));
});

// ---------------------------------------------------------------------------
// Retry policy
// ---------------------------------------------------------------------------

test("retry policy: 2xx delivered, 408/429/5xx retry, other 4xx dead-letter, Retry-After honored", () => {
  const now = Date.UTC(2030, 0, 1);
  assert.equal(classifyResponse(204, null, now).kind, "delivered");
  // Redirects are never followed (redirect: "manual"), so any 3xx is final.
  for (const status of [0, 301, 302, 307, 308, 400, 401, 403, 404, 410, 422]) assert.equal(classifyResponse(status, null, now).kind, "dead_letter", String(status));
  for (const status of [408, 500, 502, 503]) assert.equal(classifyResponse(status, null, now).kind, "retry", String(status));
  assert.deepEqual(classifyResponse(429, "7", now), { kind: "retry", status: 429, retryAfterMs: 7000 });
  assert.equal(parseRetryAfterMs(new Date(now + 3000).toUTCString(), now), 3000);
  assert.equal(parseRetryAfterMs("soon", now), null);
});

test("retry policy: +5s/+25s/+120s with ±20% jitter, capped at expiry and attempt count", () => {
  const now = 0;
  const far = 10 * 60_000;
  const retry = { kind: "retry" } as const;
  assert.deepEqual([0, 1, 2].map((i) => nextRetryDelayMs(i, retry, now, far, () => 0.5)), [5_000, 25_000, 120_000]);
  assert.equal(nextRetryDelayMs(0, retry, now, far, () => 0), 4_000);
  assert.equal(nextRetryDelayMs(0, retry, now, far, () => 1), 6_000);
  assert.equal(nextRetryDelayMs(3, retry, now, far), null, "schedule exhausted");
  assert.equal(nextRetryDelayMs(2, retry, now, 60_000, () => 0.5), null, "never past expires_at");
  assert.equal(nextRetryDelayMs(0, { kind: "retry", retryAfterMs: 1_500 }, now, far), 1_500);
  assert.equal(nextRetryDelayMs(0, { kind: "dead_letter" }, now, far), null);
});

function clock(start = Date.UTC(2030, 0, 1)) {
  let t = start;
  const sleeps: number[] = [];
  return {
    now: () => t,
    sleep: async (ms: number) => {
      sleeps.push(ms);
      t += ms;
    },
    sleeps,
  };
}

function scriptedFetch(statuses: Array<number | Error>, headers: Record<string, string> = {}) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  const fetcher = async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    const next = statuses.shift() ?? 200;
    if (next instanceof Error) throw next;
    return new Response("upstream body is discarded", { status: next, headers });
  };
  return { fetcher, calls };
}

test("dispatch: retries follow the schedule and stop at the waitUntil budget", async () => {
  const c = clock();
  const n = notice(30 * 60_000, c.now());
  const target = { record: { adapter: "slack" } as NotificationTargetRecord, url: "https://hooks.slack.com/services/x" };
  const generous = scriptedFetch([503, new Error("network"), 200]);
  const delivered = await dispatchToTarget(target, n, { fetcher: generous.fetcher, now: c.now, sleep: c.sleep, random: () => 0.5, budgetMs: 10 * 60_000 });
  assert.equal(delivered, "delivered");
  assert.deepEqual(c.sleeps, [5_000, 25_000]);
  assert.equal(generous.calls.length, 3);
  assert.ok(generous.calls.every((call) => call.init.redirect === "manual" && call.init.signal instanceof AbortSignal));

  const c2 = clock();
  const bounded = scriptedFetch([503, 503, 503]);
  const result = await dispatchToTarget(target, notice(30 * 60_000, c2.now()), { fetcher: bounded.fetcher, now: c2.now, sleep: c2.sleep, random: () => 0.5 });
  assert.equal(result, "abandoned", "the +25s retry would exceed the waitUntil budget");
  assert.equal(bounded.calls.length, 2);
  assert.ok(c2.sleeps.reduce((a, b) => a + b, 0) <= WAIT_UNTIL_BUDGET_MS);
});

test("dispatch: 4xx dead-letters at once, 429 honors Retry-After, expiry caps retries", async () => {
  const target = { record: { adapter: "discord" } as NotificationTargetRecord, url: "https://discord.com/api/webhooks/1/a" };
  const c = clock();
  const gone = scriptedFetch([404]);
  assert.equal(await dispatchToTarget(target, notice(60_000, c.now()), { fetcher: gone.fetcher, now: c.now, sleep: c.sleep }), "dead_letter");
  assert.equal(gone.calls.length, 1);

  const cRedirect = clock();
  const redirected = scriptedFetch([302, 200], { location: "https://169.254.169.254/latest" });
  assert.equal(await dispatchToTarget(target, notice(60_000, cRedirect.now()), { fetcher: redirected.fetcher, now: cRedirect.now, sleep: cRedirect.sleep }), "dead_letter");
  assert.equal(redirected.calls.length, 1, "a redirect is never followed or retried");

  const c2 = clock();
  const limited = scriptedFetch([429, 200], { "retry-after": "2" });
  assert.equal(await dispatchToTarget(target, notice(60_000, c2.now()), { fetcher: limited.fetcher, now: c2.now, sleep: c2.sleep }), "delivered");
  assert.deepEqual(c2.sleeps, [2_000]);

  const c3 = clock();
  const expiring = scriptedFetch([500, 500, 500]);
  const result = await dispatchToTarget(target, notice(20_000, c3.now()), { fetcher: expiring.fetcher, now: c3.now, sleep: c3.sleep, random: () => 0.5, budgetMs: 10 * 60_000 });
  assert.equal(result, "expired");
  assert.deepEqual(c3.sleeps, [5_000]);

  const c4 = clock();
  assert.equal(await dispatchToTarget(target, notice(-1, c4.now()), { fetcher: expiring.fetcher, now: c4.now, sleep: c4.sleep }), "expired");
});

test("dispatch: a custom target resolving to a private address is never fetched", async () => {
  const c = clock();
  const sent = scriptedFetch([200]);
  const result = await dispatchToTarget(
    { record: { adapter: "generic" } as NotificationTargetRecord, url: "https://rebind.example.com/x", secret: "s".repeat(32) },
    notice(60_000, c.now()),
    { fetcher: sent.fetcher, now: c.now, sleep: c.sleep, resolver: async (_h, t) => (t === "A" ? [{ address: "169.254.169.254", ttl: 300 }] : []) },
  );
  assert.equal(result, "rejected");
  assert.equal(sent.calls.length, 0);
});

test("dispatch: every retry re-validates DNS, so a rebind to a private address stops delivery", async () => {
  const c = clock();
  const sent = scriptedFetch([503, 200]);
  const answers = ["93.184.216.34", "10.0.0.7"];
  const lookups: string[] = [];
  const result = await dispatchToTarget(
    { record: { adapter: "generic" } as NotificationTargetRecord, url: "https://rebind.example.com/x", secret: "s".repeat(32) },
    notice(60_000, c.now()),
    {
      fetcher: sent.fetcher,
      now: c.now,
      sleep: c.sleep,
      random: () => 0.5,
      resolver: async (_h, t) => {
        if (t !== "A") return [];
        const address = lookups.length < 1 ? answers[0]! : answers[1]!;
        lookups.push(address);
        return [{ address, ttl: 300 }];
      },
    },
  );
  assert.equal(result, "rejected");
  assert.equal(sent.calls.length, 1, "only the pre-rebind attempt was sent");
  assert.deepEqual(c.sleeps, [5_000]);
  assert.deepEqual(lookups, ["93.184.216.34", "10.0.0.7"], "DNS re-resolved after the retry sleep");
});

// ---------------------------------------------------------------------------
// Encrypted storage + fan-out
// ---------------------------------------------------------------------------

test("target fields are AES-GCM sealed and bound to their row and column", async () => {
  const sealed = await encryptTargetField(SECRET, "ntg_a", "url", "https://hooks.slack.com/services/x");
  assert.doesNotMatch(sealed, /hooks\.slack/);
  assert.equal(await decryptTargetField(SECRET, "ntg_a", "url", sealed), "https://hooks.slack.com/services/x");
  assert.equal(await decryptTargetField(SECRET, "ntg_b", "url", sealed), null, "row swap");
  assert.equal(await decryptTargetField(SECRET, "ntg_a", "secret", sealed), null, "column swap");
  assert.equal(await decryptTargetField("another-secret-value-0123456789abcd", "ntg_a", "url", sealed), null, "wrong key");
  assert.equal(await decryptTargetField(SECRET, "ntg_a", "url", `${sealed.slice(0, -2)}AA`), null, "tamper");
  for (const extra of [`${sealed}.x`, `${sealed}.`, sealed.split(".").slice(0, 2).join(".")]) {
    assert.equal(await decryptTargetField(SECRET, "ntg_a", "url", extra), null, `exactly three segments: ${extra.split(".").length}`);
  }
});

const OWNER_ROW = "INSERT OR IGNORE INTO principals (id, tenant_id, kind, display_name, created_at) VALUES ('prin_owner', 'ten_default', 'human', 'Owner', '2030-01-01T00:00:00Z')";

function sqliteWithOwner(): ReturnType<typeof sqliteStore> {
  const opened = sqliteStore();
  opened.db.exec("INSERT OR IGNORE INTO tenants (id, name, created_at) VALUES ('ten_default', 'Default', '2030-01-01T00:00:00Z')");
  opened.db.exec(OWNER_ROW);
  return opened;
}

for (const [kind, make] of [["memory", () => new MemoryStore()], ["sqlite", () => sqliteWithOwner().store]] as const) {
  test(`${kind}: fan-out signs generic targets, skips disabled ones, and rejects tampered rows`, async () => {
    const store: ControlPlaneStore = make();
    await store.ensureBootstrap();
    const generic = await seedTarget(store, "generic", "https://hooks.example.com/approve", { secret: `whsec_${Buffer.alloc(24, 7).toString("base64")}` });
    await seedTarget(store, "slack", "https://hooks.slack.com/services/disabled", { enabled: false });
    const sent = scriptedFetch([200]);
    const summary = await dispatchApprovalWebhooks(store, SECRET, ISSUER, {
      operation_id: "op_fan",
      principal: "prin_owner",
      device_id: "dev_1",
      tool: "ownmesh_fs_delete",
      payload_hash: "c".repeat(64),
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    }, { fetcher: sent.fetcher, resolver: publicDns() });
    assert.deepEqual(summary, { delivered: 1, dead_letter: 0, expired: 0, abandoned: 0, rejected: 0 });
    assert.equal(sent.calls.length, 1);
    assert.equal(sent.calls[0]!.url, "https://hooks.example.com/approve");
    const body = JSON.parse(String(sent.calls[0]!.init.body));
    assert.equal(body.data.approval_id, "op_fan");
    assert.equal(JSON.stringify(body).includes("payload"), false);
    assert.match((sent.calls[0]!.init.headers as Record<string, string>)["webhook-signature"]!, /^v1,/);

    // A row sealed under another id never decrypts (rejected, never sent).
    const moved = await seedTarget(store, "slack", "https://hooks.slack.com/services/moved");
    await store.notifications.delete("prin_owner", generic.id);
    await store.notifications.delete("prin_owner", moved.id);
    await store.notifications.put({ ...moved, id: "ntg_swapped_row_000" });
    const again = scriptedFetch([200]);
    const tampered = await dispatchApprovalWebhooks(store, SECRET, ISSUER, {
      operation_id: "op_fan2", principal: "prin_owner", expires_at: new Date(Date.now() + 60_000).toISOString(),
    }, { fetcher: again.fetcher });
    assert.equal(tampered.rejected, 1);
    assert.equal(again.calls.length, 0);
  });

  test(`${kind}: per-principal target cap is enforced by the store`, async () => {
    const store: ControlPlaneStore = make();
    await store.ensureBootstrap();
    for (let i = 0; i < MAX_NOTIFICATION_TARGETS; i += 1) await seedTarget(store, "slack", `https://hooks.slack.com/services/${i}`);
    const id = "ntg_over_the_cap_000";
    const over = await store.notifications.put({
      id, principal_id: "prin_owner", adapter: "slack", url_encrypted: await encryptTargetField(SECRET, id, "url", "https://hooks.slack.com/services/9"),
      secret_encrypted: null, secret_prev_encrypted: null, enabled: true, created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    });
    assert.equal(over, false);
  });
}

test("sqlite: deleting the principal cascades to its webhook targets", async () => {
  const { store, db } = sqliteWithOwner();
  await seedTarget(store, "slack", "https://hooks.slack.com/services/x");
  assert.equal((await store.notifications.list("prin_owner")).length, 1);
  db.exec("PRAGMA foreign_keys = ON");
  db.exec("DELETE FROM principals WHERE id = 'prin_owner'");
  assert.equal((await store.notifications.list("prin_owner")).length, 0);
});

test("notifyApprovalRequired fans out webhooks without VAPID and does nothing without a secret", () => {
  const store = new MemoryStore();
  const waited: Promise<unknown>[] = [];
  const event = { operation_id: "op_n", principal: "prin_owner", expires_at: new Date(Date.now() + 60_000).toISOString() };
  notifyApprovalRequired(store, { SESSION_SECRET: SECRET }, ISSUER, event, (p) => waited.push(p));
  assert.equal(waited.length, 1, "webhook fan-out only (no VAPID keys)");
  notifyApprovalRequired(store, {}, ISSUER, event, (p) => waited.push(p));
  assert.equal(waited.length, 1);
});

// ---------------------------------------------------------------------------
// Owner management routes
// ---------------------------------------------------------------------------

async function signedInOwner() {
  const store = sqliteStore().store;
  await store.ensureBootstrap();
  __setTestStore(store);
  const env = await ownerEnv();
  const fetcher: Fetch = (request) => worker.fetch(request, env, ctx);
  const jar = new CookieJar();
  const registered = await ceremony(fetcher, jar, await SoftAuthenticator.create(), "/auth/passkey/register", "register", {
    owner_code: OWNER_CODE,
    return_to: "/settings/passkeys",
  });
  assert.equal(registered.status, 200, await registered.clone().text());
  return { store, fetcher, jar, env };
}

test("routes: owner creates, lists, rotates, disables, and deletes targets; secrets never listed", async () => {
  const { store, fetcher, jar, env } = await signedInOwner();
  try {
    const created = await postJson(fetcher, jar, "/settings/webhooks", { adapter: "slack", url: "https://hooks.slack.com/services/T/B/secret-path" });
    assert.equal(created.status, 201, await created.clone().text());
    const slack = (await created.json()) as { id: string; host: string; secret?: string };
    assert.equal(slack.host, "hooks.slack.com");
    assert.equal(slack.secret, undefined);

    const row = (await store.notifications.list("prin_owner"))[0]!;
    assert.doesNotMatch(row.url_encrypted, /secret-path/);
    assert.equal(await decryptTargetField(env.SESSION_SECRET, row.id, "url", row.url_encrypted), "https://hooks.slack.com/services/T/B/secret-path");

    const listed = await fetcher(new Request(`${ISSUER}/settings/webhooks`, { headers: { cookie: jar.header() } }));
    const listBody = await listed.text();
    assert.equal(listed.status, 200);
    assert.doesNotMatch(listBody, /secret-path/);

    const rejected = await postJson(fetcher, jar, "/settings/webhooks", { adapter: "generic", url: "https://169.254.169.254/latest/meta-data" });
    assert.equal(rejected.status, 400);
    assert.equal(((await rejected.json()) as { reason: string }).reason, "ip_literal_forbidden");

    assert.equal((await postJson(fetcher, jar, "/settings/webhooks/enable", { id: slack.id, enabled: false })).status, 200);
    assert.equal((await store.notifications.list("prin_owner", { enabledOnly: true })).length, 0);
    assert.equal((await postJson(fetcher, jar, "/settings/webhooks/rotate", { id: slack.id })).status, 404, "only generic targets rotate");
    assert.equal((await postJson(fetcher, jar, "/settings/webhooks/delete", { id: slack.id })).status, 200);
    assert.equal((await store.notifications.list("prin_owner")).length, 0);
  } finally {
    __setTestStore(null);
  }
});

test("routes: anonymous, cross-origin, and malformed requests are refused", async () => {
  const { fetcher, jar } = await signedInOwner();
  try {
    const anonymous = await fetcher(new Request(`${ISSUER}/settings/webhooks`));
    assert.equal(anonymous.status, 401);
    const noSession = await postJson(fetcher, new CookieJar(), "/settings/webhooks", { adapter: "slack", url: "https://hooks.slack.com/services/x" });
    assert.equal(noSession.status, 401);
    const crossOrigin = await fetcher(new Request(`${ISSUER}/settings/webhooks`, {
      method: "POST",
      headers: { origin: "https://evil.example", "content-type": "application/json", cookie: jar.header() },
      body: JSON.stringify({ adapter: "slack", url: "https://hooks.slack.com/services/x" }),
    }));
    assert.equal(crossOrigin.status, 403);
    assert.equal((await postJson(fetcher, jar, "/settings/webhooks", { adapter: "smtp", url: "https://x.example.com" })).status, 400);
    assert.equal((await postJson(fetcher, jar, "/settings/webhooks", { adapter: "pushover", url: "https://api.pushover.net/1/messages.json", secret: "short" })).status, 400);
  } finally {
    __setTestStore(null);
  }
});

test("production path: a device approval ask committed by DeviceRoom reaches the owner's webhook", async () => {
  const deviceId = "dev_webhook_ask01";
  const { adapter, store } = openSqlite();
  const { agentToken } = await seedDevice(store, deviceId);
  const operationId = "op_webhook_ask_01";
  const now = Date.now();
  await store.putMcpOperation({
    operation_id: operationId, tenant_id: DEFAULT_TENANT, principal_id: ROOM_PRINCIPAL, device_id: deviceId, tool: "ownmesh_command_run",
    status: "pending", summary: "routed", data: {}, truncated: false, next_cursor: null, approval_required: false, warnings: [],
    correlation_id: operationId, payload_hash: "d".repeat(64), expires_at: new Date(now + 60_000).toISOString(),
    policy_authority: "ownmesh_device", created_at: new Date(now).toISOString(), updated_at: new Date(now).toISOString(),
  });
  const id = "ntg_production_path0";
  await store.notifications.put({
    id, principal_id: ROOM_PRINCIPAL, adapter: "slack", url_encrypted: await encryptTargetField(ROOM_SECRET, id, "url", "https://hooks.slack.com/services/T/B/ask"),
    secret_encrypted: null, secret_prev_encrypted: null, enabled: true, created_at: new Date(now).toISOString(), updated_at: new Date(now).toISOString(),
  });
  const state = mockState();
  const room = new DeviceRoom(state, { DB: adapter as unknown as D1Database, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ROOM_ISSUER });
  await room.ready;
  room.deviceId = deviceId;
  room.router.deviceId = deviceId;
  room.router.pending.set(operationId, {
    correlation_id: operationId, type: "command.run", from_session: "http", created_at: now,
    expires_at: new Date(now + 60_000).toISOString(), payload: { operation_id: operationId }, dispatch_count: 1,
  });
  const agent = mockSocket(attachment("agent", deviceId, "ags_webhook", await sha256Hex(agentToken)));
  room.wsSessions.set(agent as unknown as WebSocket, "ags_webhook");
  room.router.registerSession(agent.attachment!);

  const sent: Array<{ url: string; init: RequestInit }> = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    sent.push({ url: String(input), init: init ?? {} });
    return new Response("ok", { status: 200 });
  }) as typeof fetch;
  try {
    await room.webSocketMessage(agent as unknown as WebSocket, JSON.stringify(envelope("ags_webhook", "operation.result", deviceId, {
      operation_contract: "ownmesh.operation/1.0", operation_id: operationId, status: "failed",
      error: { code: "OWNMESH_E_APPROVAL_REQUIRED", message: "ask", details: { approval_id: "apr_webhook_1" } },
    }, operationId)));
    assert.equal((await store.getMcpOperation(operationId))?.status, "approval_required");
    assert.equal(state.waited.length, 1, "webhook fan-out handed to waitUntil (no VAPID configured)");
    await Promise.all(state.waited);
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.url, "https://hooks.slack.com/services/T/B/ask");
  assert.equal(sent[0]!.init.redirect, "manual");
  const body = String(sent[0]!.init.body);
  assert.match(body, new RegExp(`${ROOM_ISSUER}/approve\\?operation_id=${operationId}`));
  assert.match(body, /ownmesh_command_run on dev_webhook_ask01/);
});
