import assert from "node:assert/strict";
import test from "node:test";
import worker, { type Env } from "./index.ts";

function limiter(
  captured: string[],
  success: boolean,
): NonNullable<Env["MCP_RATE_LIMITER"]> {
  return {
    async limit({ key }) {
      captured.push(key);
      return { success };
    },
  };
}

test("MCP limiter rejects before storage and never exposes the bearer", async () => {
  const credentialKeys: string[] = [];
  const addressKeys: string[] = [];
  const response = await worker.fetch(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: {
        authorization: "Bearer at_distinctive_secret",
        "cf-connecting-ip": "192.0.2.20",
      },
      body: "{}",
    }),
    {
      MCP_RATE_LIMITER: limiter(credentialKeys, false),
      MCP_IP_RATE_LIMITER: limiter(addressKeys, true),
    },
    {} as ExecutionContext,
  );
  assert.equal(response.status, 429);
  assert.equal(response.headers.get("retry-after"), "60");
  assert.equal(credentialKeys.length, 2);
  assert.equal(credentialKeys[0], addressKeys[0], "the strict address budget is charged too");
  assert.equal(addressKeys.length, 1);
  for (const key of [...credentialKeys, ...addressKeys]) {
    assert.equal(key.includes("at_distinctive_secret"), false);
    assert.equal(key.includes("192.0.2.20"), false);
  }
  assert.ok(addressKeys[0]!.includes(":addr:"));
  assert.ok(credentialKeys[1]!.includes(":cred:"));
});

/**
 * The guard must bind to something the caller cannot choose.
 *
 * Keying on `Authorization` first let an unauthenticated attacker randomise
 * that header per request, land in a fresh bucket every time, and never reach
 * the threshold — defeating the counter entirely. The connection address is
 * assigned by Cloudflare, so the address bucket has to stay constant across
 * varying credentials.
 */
test("varying Authorization cannot escape the coarse address bucket", async () => {
  const addressKeys = new Set<string>();
  for (const credential of ["Bearer aaa", "Bearer bbb", "Bearer ccc"]) {
    const capturedAddress: string[] = [];
    const capturedCredential: string[] = [];
    await worker.fetch(
      new Request("https://cp.test/mcp", {
        method: "POST",
        headers: { authorization: credential, "cf-connecting-ip": "198.51.100.7" },
        body: "{}",
      }),
      {
        MCP_RATE_LIMITER: limiter(capturedCredential, true),
        MCP_IP_RATE_LIMITER: limiter(capturedAddress, false),
      },
      {} as ExecutionContext,
    );
    const addressKey = capturedAddress.find((key) => key.includes(":addr:"));
    assert.ok(addressKey, "an address-keyed bucket must always be counted");
    addressKeys.add(addressKey!);
  }
  assert.equal(
    addressKeys.size,
    1,
    "the address bucket must not change when the caller varies its credential",
  );
});

test("unauthenticated bootstrap traffic is counted by address alone", async () => {
  const captured: string[] = [];
  const response = await worker.fetch(
    new Request("https://cp.test/auth/passkey/register/options", {
      method: "POST",
      headers: { "cf-connecting-ip": "203.0.113.5" },
      body: "{}",
    }),
    { AUTH_RATE_LIMITER: limiter(captured, false) },
    {} as ExecutionContext,
  );
  assert.equal(response.status, 429);
  assert.equal(captured.length, 1);
  assert.ok(captured[0]!.includes(":addr:"));
  assert.equal(captured[0]!.includes("203.0.113.5"), false);
});

test("OAuth mutation limiter returns a no-store 429", async () => {
  const captured: string[] = [];
  const response = await worker.fetch(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "cf-connecting-ip": "192.0.2.10" },
      body: "grant_type=refresh_token",
    }),
    { AUTH_RATE_LIMITER: limiter(captured, false) },
    {} as ExecutionContext,
  );
  assert.equal(response.status, 429);
  assert.equal(response.headers.get("cache-control"), "no-store, no-cache");
  assert.equal(captured.length, 1);
  assert.equal(captured[0]!.includes("192.0.2.10"), false);
});

test("only the explicit loopback dev bypass skips rate limiting", async () => {
  const localKeys: string[] = [];
  const local = await worker.fetch(
    new Request("http://127.0.0.1:8787/mcp", { method: "POST", body: "{}" }),
    {
      MCP_RATE_LIMITER: limiter(localKeys, false),
      OWNMESH_DEV_AUTH_BYPASS: "true",
      OAUTH_ISSUER: "http://127.0.0.1:8787",
    },
    {} as ExecutionContext,
  );
  assert.notEqual(local.status, 429);
  assert.deepEqual(localKeys, []);

  const remoteKeys: string[] = [];
  const remote = await worker.fetch(
    new Request("https://cp.test/mcp", { method: "POST", body: "{}" }),
    {
      MCP_RATE_LIMITER: limiter(remoteKeys, false),
      OWNMESH_DEV_AUTH_BYPASS: "true",
      OAUTH_ISSUER: "https://cp.test",
    },
    {} as ExecutionContext,
  );
  assert.equal(remote.status, 429);
  assert.equal(remoteKeys.length, 1);
});

test("lockdown and containment share an emergency bucket independent of ordinary traffic", async () => {
  const ordinary: string[] = [];
  const emergency: string[] = [];
  const env = { AUTH_RATE_LIMITER: limiter(ordinary, false), EMERGENCY_RATE_LIMITER: limiter(emergency, false) };
  for (const path of ["/v2/admin/lockdown", "/v2/admin/lockdown/lift", "/v1/devices/dev_abc/contain"]) {
    const response = await worker.fetch(
      new Request(`https://cp.test${path}`, { method: "POST", headers: { "cf-connecting-ip": "192.0.2.30" }, body: "{}" }),
      env, {} as ExecutionContext,
    );
    assert.equal(response.status, 429, path);
  }
  assert.deepEqual(ordinary, []);
  assert.equal(emergency.length, 3);
  assert.equal(new Set(emergency).size, 1);
});

test("public routes charge the same strict address budget regardless of supplied credentials", async () => {
  const strict: string[] = [];
  const env = { AUTH_RATE_LIMITER: limiter(strict, false) };
  for (const [path, method] of [
    ["/oauth/device_authorization", "POST"], ["/oauth/token", "POST"], ["/auth/passkey/options", "POST"],
    ["/oauth/authorize", "GET"], ["/not-found", "GET"], ["/.well-known/oauth-protected-resource/mcp/v2", "GET"],
  ]) {
    const variants: Record<string, string>[] = [{}, { authorization: "Bearer placeholder" }, { cookie: "session=placeholder" }];
    for (const headers of variants) {
      const response = await worker.fetch(new Request(`https://cp.test${path}`, {
        method, headers: { ...headers, "cf-connecting-ip": "203.0.113.4" },
      }), env, {} as ExecutionContext);
      assert.equal(response.status, 429, path);
    }
  }
  assert.equal(strict.length, 18);
  assert.equal(new Set(strict).size, 1);
});
