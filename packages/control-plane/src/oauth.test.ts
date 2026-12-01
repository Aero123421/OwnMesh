import assert from "node:assert/strict";
import test from "node:test";
import { __test, MCP_TOOLS } from "./index.ts";
import {
  canonicalMcpResource,
  consentClientProvenance,
  consentDisplayName,
  handleAuthorize,
  handleDeviceAuthorization,
  handleRegister,
  handleToken,
  isAllowedCimdClientId,
  isLoopbackRedirectUri,
  normalizeOAuthResource,
  oauthMetadata,
  redirectMatchesAny,
  redirectMatchesRegistration,
} from "./oauth.ts";
import { chatGptOAuthPair } from "./owner-auth.ts";
import { MemoryStore } from "./store.ts";
import { pkceS256Challenge, verifyPkceS256 } from "./util.ts";

test("refresh token reuse is detected and family revoked", async () => {
  __test.reset();
  const first = await __test.issueTokens("client", "user1", "ownmesh.read offline_access");
  const body1 = new URLSearchParams({
    grant_type: "refresh_token", client_id: "client",
    refresh_token: first.refresh_token,
  });
  const res1 = await __test.handleOAuthToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: body1,
    }),
  );
  assert.equal(res1.status, 200);
  const rotated = (await res1.json()) as { refresh_token: string; access_token: string };

  // A duplicate retry within the receipt TTL converges to the same token set.
  const resDup = await __test.handleOAuthToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: "client",
        refresh_token: first.refresh_token,
      }),
    }),
  );
  assert.equal(resDup.status, 200);
  const dup = (await resDup.json()) as { refresh_token: string; access_token: string };
  assert.equal(dup.access_token, rotated.access_token);
  assert.equal(dup.refresh_token, rotated.refresh_token);

  // Advance the family so the original refresh is no longer a benign retry.
  const res2 = await __test.handleOAuthToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: "client",
        refresh_token: rotated.refresh_token,
      }),
    }),
  );
  assert.equal(res2.status, 200);

  const resReuse = await __test.handleOAuthToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: "client",
        refresh_token: first.refresh_token,
      }),
    }),
  );
  assert.equal(resReuse.status, 400);
  const err = (await resReuse.json()) as { error_description?: string };
  assert.match(err.error_description || "", /reuse/i);

  assert.equal(await __test.getAccess(first.access_token), null);
  assert.equal(await __test.getAccess(rotated.access_token), null);
});

test("revoke invalidates access token immediately", async () => {
  __test.reset();
  const tok = await __test.issueTokens("c", "u", "ownmesh.read");
  assert.ok(await __test.getAccess(tok.access_token));
  await __test.handleOAuthRevoke(
    new Request("https://cp.test/oauth/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: tok.access_token }),
    }),
  );
  assert.equal(await __test.getAccess(tok.access_token), null);
});

test("MCP catalog separates raw shell from structured command", () => {
  const names = MCP_TOOLS.map((t) => t.name);
  assert.ok(names.includes("ownmesh_command_run"));
  assert.ok(names.includes("ownmesh_command_shell"));
  assert.notEqual(
    MCP_TOOLS.find((t) => t.name === "ownmesh_command_run"),
    MCP_TOOLS.find((t) => t.name === "ownmesh_command_shell"),
  );
});

test("write scope required for exec tools helper", async () => {
  __test.reset();
  const readOnly = await __test.issueTokens("c", "u", "ownmesh.read");
  assert.equal(__test.requireScope(readOnly.scope, "ownmesh.exec"), false);
  const full = await __test.issueTokens("c", "u", "ownmesh.write ownmesh.exec");
  assert.equal(__test.requireScope(full.scope, "ownmesh.exec"), true);
});

test("redirect_uri exact match enforced on authorize", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_exact",
    tenant_id: "ten_default",
    client_name: "t",
    redirect_uris: ["http://127.0.0.1:8750/callback"],
    created_at: new Date().toISOString(),
  });

  const bad = await handleAuthorize(
    new Request(
      "https://cp.test/oauth/authorize?response_type=code&client_id=client_exact&redirect_uri=http://evil.example/cb&code_challenge=abc&code_challenge_method=S256&scope=ownmesh.read&resource=https%3A%2F%2Fcp.test%2Fmcp",
    ),
    store,
    "https://cp.test",
  );
  assert.equal(bad.status, 400);
  const body = (await bad.json()) as { error_description?: string };
  assert.match(body.error_description || "", /exact/i);

  const good = await handleAuthorize(
    new Request(
      "https://cp.test/oauth/authorize?response_type=code&client_id=client_exact&redirect_uri=http://127.0.0.1:8750/callback&code_challenge=abc&code_challenge_method=S256&scope=ownmesh.read&auto=1&resource=https%3A%2F%2Fcp.test%2Fmcp",
    ),
    store,
    "https://cp.test",
    { allowDevBypass: true },
  );
  assert.equal(good.status, 302);
  const loc = good.headers.get("location") || "";
  assert.ok(loc.startsWith("http://127.0.0.1:8750/callback"));
  assert.ok(new URL(loc).searchParams.get("code"));
});

test("authorization_code + PKCE S256 exchange", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const verifier = "0123456789012345678901234567890123456789013"; // 43+ chars
  // compute challenge
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  const challenge = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  assert.equal(await verifyPkceS256(verifier, challenge), true);

  await store.putClient({
    client_id: "client_pkce",
    tenant_id: "ten_default",
    client_name: "cli",
    redirect_uris: ["http://127.0.0.1:8750/callback"],
    created_at: new Date().toISOString(),
  });
  const authRes = await handleAuthorize(
    new Request(
      `https://cp.test/oauth/authorize?response_type=code&client_id=client_pkce&redirect_uri=${encodeURIComponent("http://127.0.0.1:8750/callback")}&code_challenge=${challenge}&code_challenge_method=S256&scope=ownmesh.read offline_access&auto=1&resource=${encodeURIComponent("https://cp.test/mcp")}`,
    ),
    store,
    "https://cp.test",
    { allowDevBypass: true },
  );
  const code = new URL(authRes.headers.get("location")!).searchParams.get("code")!;
  const tokRes = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:8750/callback",
        client_id: "client_pkce",
        code_verifier: verifier,
        resource: "https://cp.test/mcp",}),
    }),
    store,
  );
  assert.equal(tokRes.status, 200);
  const tok = (await tokRes.json()) as { access_token: string; refresh_token: string };
  assert.ok(tok.access_token.startsWith("atk_"));
  assert.ok(tok.refresh_token.startsWith("rtk_"));
});


test("authorization code binding mismatch does not burn the code", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const verifier = "0123456789012345678901234567890123456789013";
  const challenge = await pkceS256Challenge(verifier);
  await store.putClient({
    client_id: "client_retry",
    tenant_id: "ten_default",
    client_name: "retry",
    redirect_uris: ["http://127.0.0.1:8750/callback"],
    created_at: new Date().toISOString(),
  });
  await store.putAuthCode({
    code: "ac_retry", client_id: "client_retry", principal_id: "prin_dev",
    redirect_uri: "http://127.0.0.1:8750/callback", scope: "ownmesh.read",
    code_challenge: challenge, code_challenge_method: "S256",
    expires_at: Date.now() + 60_000, used: false,
  });

  const wrong = await handleToken(new Request("https://cp.test/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code: "ac_retry",
      redirect_uri: "http://127.0.0.1:8750/callback", client_id: "client_retry",
      code_verifier: "1123456789012345678901234567890123456789013",
        resource: "https://cp.test/mcp",}),
  }), store);
  assert.equal(wrong.status, 400);
  assert.deepEqual(await wrong.json(), { error: "invalid_grant" });

  const correct = await handleToken(new Request("https://cp.test/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code", code: "ac_retry",
      redirect_uri: "http://127.0.0.1:8750/callback", client_id: "client_retry",
      code_verifier: verifier,
        resource: "https://cp.test/mcp",}),
  }), store);
  assert.equal(correct.status, 200);
});

test("authorization code concurrent valid redemption succeeds exactly once", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const verifier = "concurrent-verifier-012345678901234567890123456789012345";
  const challenge = await pkceS256Challenge(verifier);
  await store.putClient({
    client_id: "client_race", tenant_id: "ten_default", client_name: "race",
    redirect_uris: ["http://127.0.0.1:8750/callback"], created_at: new Date().toISOString(),
  });
  await store.putAuthCode({
    code: "ac_race", client_id: "client_race", principal_id: "prin_dev",
    redirect_uri: "http://127.0.0.1:8750/callback", scope: "ownmesh.read",
    code_challenge: challenge, code_challenge_method: "S256", expires_at: Date.now() + 60_000, used: false,
  });
  const makeRequest = () => new Request("https://cp.test/oauth/token", {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "authorization_code", code: "ac_race",
      redirect_uri: "http://127.0.0.1:8750/callback", client_id: "client_race", code_verifier: verifier,
        resource: "https://cp.test/mcp",}),
  });
  const responses = await Promise.all([handleToken(makeRequest(), store), handleToken(makeRequest(), store)]);
  assert.deepEqual(responses.map((response) => response.status).sort(), [200, 400]);
});

test("device authorization retries user-code collisions without overwriting", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_collision", tenant_id: "ten_default", client_name: "collision",
    redirect_uris: [], created_at: new Date().toISOString(),
  });
  await store.putDeviceCode({
    device_code: "existing", user_code: "BCDF-GHJK", client_id: "client_collision",
    scope: "ownmesh.read", verification_uri: "https://cp.test/oauth/device", interval_sec: 5,
    expires_at: Date.now() + 60_000, status: "pending",
  });
  const candidates = ["BCDF-GHJK", "JKLM-NPQR"];
  const { handleDeviceAuthorization } = await import("./oauth.ts");
  const response = await handleDeviceAuthorization(new Request("https://cp.test/oauth/device_authorization", {
    method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: "client_collision", scope: "ownmesh.read" }),
  }), store, "https://cp.test", () => candidates.shift()!);
  assert.equal(response.status, 200);
  const body = await response.json() as { user_code: string; device_code: string };
  assert.equal(body.user_code, "JKLM-NPQR");
  assert.equal((await store.getDeviceCodeByUserCode("BCDF-GHJK"))?.device_code, "existing");
  assert.equal((await store.getDeviceCodeByUserCode("JKLM-NPQR"))?.device_code, body.device_code);
});

test("ChatGPT DCR and stable CIMD authorization receive refresh tokens without offline_access", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const cases = [
    {
      name: "dcr",
      clientId: "client_chatgpt_b6nceskp3dnc",
      redirectUri: "https://chatgpt.com/connector/oauth/b6NcEskp3DnC",
    },
    {
      name: "cimd",
      clientId: "https://chatgpt.com/oauth/client.json",
      redirectUri: "https://chatgpt.com/connector_platform_oauth_redirect",
    },
  ];
  for (const { name, clientId, redirectUri } of cases) {
    const verifier = `chatgpt-${name}-verifier-012345678901234567890123456789`;
    const code = `code_chatgpt_${name}_refresh`;
    await store.putClient({
      client_id: clientId,
      tenant_id: "ten_default",
      client_name: "ChatGPT",
      redirect_uris: [redirectUri],
      created_at: new Date().toISOString(),
    });
    await store.putAuthCode({
      code,
      client_id: clientId,
      principal_id: "prin_dev",
      redirect_uri: redirectUri,
      scope: "ownmesh.read",
      code_challenge: await pkceS256Challenge(verifier),
      code_challenge_method: "S256",
      expires_at: Date.now() + 60_000,
      used: false,
    });

    const response = await handleToken(
      new Request("https://cp.test/oauth/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: verifier,
        resource: "https://cp.test/mcp",}),
      }),
      store,
    );
    assert.equal(response.status, 200);
    const token = (await response.json()) as { access_token: string; refresh_token?: string };
    assert.ok(token.access_token.startsWith("atk_"));
    assert.ok(token.refresh_token?.startsWith("rtk_"));
  }
});

test("ChatGPT refresh-token exception requires an exact client and redirect pair", async () => {
  assert.equal(
    chatGptOAuthPair(
      "https://chatgpt.com/oauth/client.json",
      "https://chatgpt.com/connector_platform_oauth_redirect",
    ),
    true,
  );
  assert.equal(
    chatGptOAuthPair(
      "https://attacker.example/oauth/client.json",
      "https://chatgpt.com/connector_platform_oauth_redirect",
    ),
    false,
  );
  assert.equal(
    chatGptOAuthPair(
      "https://chatgpt.com/oauth/client.json",
      "https://chatgpt.com/connector_platform_oauth_redirect/",
    ),
    false,
  );
});

test("device authorization grant end-to-end", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const { handleDeviceAuthorization } = await import("./oauth.ts");
  await store.putClient({
    client_id: "client_ownmesh_cli", tenant_id: "ten_default", client_name: "cli",
    redirect_uris: [], created_at: new Date().toISOString(),
  });
  const issued = await handleDeviceAuthorization(
    new Request("https://cp.test/oauth/device_authorization", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_id: "client_ownmesh_cli" }),
    }),
    store,
    "https://cp.test",
  );
  assert.equal(issued.status, 200);
  const dc = (await issued.json()) as {
    device_code: string;
    user_code: string;
    interval: number;
  };
  assert.ok(dc.device_code);
  assert.match(dc.user_code, /^[A-Z]{4}-[A-Z]{4}$/);

  // pending
  const pending = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: dc.device_code,
        client_id: "client_ownmesh_cli",
      }),
    }),
    store,
  );
  assert.equal(pending.status, 400);
  assert.equal(((await pending.json()) as { error: string }).error, "authorization_pending");

  assert.equal(await store.approveDeviceCode(dc.user_code, "prin_dev"), true);

  const done = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: dc.device_code,
        client_id: "client_ownmesh_cli",
      }),
    }),
    store,
  );
  assert.equal(done.status, 200);
  const tok = (await done.json()) as { access_token: string; refresh_token?: string };
  assert.equal((await store.getAccess(tok.access_token))?.scope, "ownmesh.read");
  assert.equal(tok.refresh_token, undefined);
});

test("dynamic client registration returns policy", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.ensurePrincipal("prin_dcr", "DCR User", "user", "ten_default");
  const tok = await store.issueTokens("client_ownmesh_cli", "prin_dcr", "ownmesh.device");
  const res = await handleRegister(
    new Request("https://cp.test/oauth/register", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${tok.access_token}`,
      },
      body: JSON.stringify({
        client_name: "Tenant App",
        redirect_uris: ["https://client.example/callback"],
      }),
    }),
    store,
    { allowDynamicRegistration: true },
  );
  assert.equal(res.status, 201);
  const body = (await res.json()) as {
    client_id: string;
    client_name: string;
    redirect_uris: string[];
    token_endpoint_auth_method: string;
    policy: { redirect_uri_match: string; dynamic_client_registration: string };
  };
  assert.ok(body.client_id);
  assert.equal(body.client_name, "Tenant App");
  assert.deepEqual(body.redirect_uris, ["https://client.example/callback"]);
  assert.equal(body.token_endpoint_auth_method, "none");
  assert.equal(body.policy.redirect_uri_match, "exact");
  assert.equal(body.policy.dynamic_client_registration, "supported");
  const stored = await store.getClient(body.client_id);
  assert.ok(stored);
  assert.equal(stored!.tenant_id, "ten_default");
  assert.equal(stored!.client_name, "Tenant App");
});

test("AS metadata does not advertise client_secret_post", () => {
  const meta = oauthMetadata("https://cp.test") as {
    token_endpoint_auth_methods_supported: string[];
    registration_endpoint?: string;
  };
  assert.deepEqual(meta.token_endpoint_auth_methods_supported, ["none"]);
  assert.equal(
    meta.token_endpoint_auth_methods_supported.includes("client_secret_post"),
    false,
  );
  // Production default: DCR disabled → endpoint omitted from metadata.
  assert.equal(meta.registration_endpoint, undefined);
});

test("AS metadata advertises registration_endpoint only when DCR enabled", () => {
  const off = oauthMetadata("https://cp.test", { allowDynamicRegistration: false }) as {
    registration_endpoint?: string;
  };
  const on = oauthMetadata("https://cp.test", { allowDynamicRegistration: true }) as {
    registration_endpoint?: string;
  };
  assert.equal(off.registration_endpoint, undefined);
  assert.equal(on.registration_endpoint, "https://cp.test/oauth/register");
});

test("register rejects token_endpoint_auth_method=client_secret_post", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.ensurePrincipal("prin_dcr2", "DCR User", "user", "ten_default");
  const tok = await store.issueTokens("client_ownmesh_cli", "prin_dcr2", "ownmesh.device");
  const res = await handleRegister(
    new Request("https://cp.test/oauth/register", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${tok.access_token}`,
      },
      body: JSON.stringify({
        client_name: "secret-client",
        redirect_uris: ["https://example.com/cb"],
        token_endpoint_auth_method: "client_secret_post",
      }),
    }),
    store,
    { allowDynamicRegistration: true },
  );
  assert.equal(res.status, 400);
  const body = (await res.json()) as { error: string };
  assert.equal(body.error, "invalid_client_metadata");
});

test("register accepts token_endpoint_auth_method=none (public client)", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.ensurePrincipal("prin_dcr3", "DCR User", "user", "ten_default");
  const tok = await store.issueTokens("client_ownmesh_cli", "prin_dcr3", "ownmesh.device");
  const res = await handleRegister(
    new Request("https://cp.test/oauth/register", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${tok.access_token}`,
      },
      body: JSON.stringify({
        client_name: "public-client",
        redirect_uris: ["https://example.com/cb"],
        token_endpoint_auth_method: "none",
      }),
    }),
    store,
    { allowDynamicRegistration: true },
  );
  assert.equal(res.status, 201);
  const body = (await res.json()) as { token_endpoint_auth_method: string };
  assert.equal(body.token_endpoint_auth_method, "none");
});

test("token endpoint rejects body client_secret (client_secret_post)", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_pkce",
    tenant_id: "ten_default",
    client_name: "cli",
    redirect_uris: ["http://127.0.0.1:8750/callback"],
    created_at: new Date().toISOString(),
  });
  // Even with a valid-looking grant shape, client_secret must fail closed.
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: "ac_fake",
        redirect_uri: "http://127.0.0.1:8750/callback",
        client_id: "client_pkce",
        code_verifier: "0123456789012345678901234567890123456789013",
        client_secret: "super-secret",
        resource: "https://cp.test/mcp",}),
    }),
    store,
  );
  assert.equal(res.status, 401);
  const body = (await res.json()) as { error: string };
  assert.equal(body.error, "invalid_client");
});

test("token endpoint rejects empty client_secret as present (not absent)", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  // Empty string must NOT be treated as "no secret" / public-client proof.
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: "rtk_whatever",
        client_id: "client_pkce",
        client_secret: "",
      }),
    }),
    store,
  );
  assert.equal(res.status, 401);
  const body = (await res.json()) as { error: string; error_description?: string };
  assert.equal(body.error, "invalid_client");
  assert.match(body.error_description || "", /client_secret/i);
});

test("token endpoint rejects Authorization: Basic (client_secret_basic)", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const basic = Buffer.from("client_pkce:super-secret").toString("base64");
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        authorization: `Basic ${basic}`,
      },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: "rtk_whatever",
        client_id: "client_pkce",
      }),
    }),
    store,
  );
  assert.equal(res.status, 401);
  const body = (await res.json()) as { error: string; error_description?: string };
  assert.equal(body.error, "invalid_client");
  assert.match(body.error_description || "", /basic|client_secret_basic/i);
});

test("token endpoint rejects token_endpoint_auth_method=client_secret_post", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const res = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: "rtk_whatever",
        token_endpoint_auth_method: "client_secret_post",
      }),
    }),
    store,
  );
  assert.equal(res.status, 401);
  const body = (await res.json()) as { error: string };
  assert.equal(body.error, "invalid_client");
});

test("CIMD registration is bounded, exact, and rejects metadata substitution", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const clientId = "https://client.example/oauth/ownmesh.json";
  const redirect = "https://client.example/oauth/callback";
  let fetches = 0;
  const fetchClientMetadata = (async (input: RequestInfo | URL, init?: RequestInit) => {
    fetches += 1;
    assert.equal(String(input), clientId);
    assert.equal(init?.redirect, "manual");
    const headers = new Headers(init?.headers);
    assert.equal(headers.has("authorization"), false);
    return new Response(JSON.stringify({
      client_id: clientId,
      client_name: "CIMD test client",
      redirect_uris: [redirect],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    }), { headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  const request = new Request(
    `https://cp.test/oauth/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirect,
      scope: "ownmesh.read",
      code_challenge: "A".repeat(43),
      code_challenge_method: "S256",
    })}&resource=${encodeURIComponent("https://cp.test/mcp")}`,
  );
  const response = await handleAuthorize(request, store, "https://cp.test", {
    principal: { id: "prin_owner", tenant_id: "ten_default" },
    fetchClientMetadata,
  });
  assert.equal(response.status, 200);
  assert.equal(fetches, 1);
  const consent = await response.text();
  const transactionId = /name="transaction_id" value="([^"]+)"/.exec(consent)?.[1];
  const csrfToken = /name="csrf_token" value="([^"]+)"/.exec(consent)?.[1];
  assert.ok(transactionId && csrfToken);
  const changedDuringConsent = await handleAuthorize(
    new Request(`https://cp.test/oauth/authorize?${new URLSearchParams({
      decision: "approve",
      transaction_id: transactionId,
      csrf_token: csrfToken,
    })}&resource=${encodeURIComponent("https://cp.test/mcp")}`, { method: "POST" }),
    store,
    "https://cp.test",
    {
      principal: { id: "prin_owner", tenant_id: "ten_default" },
      fetchClientMetadata: (async () => new Response(JSON.stringify({
        client_id: clientId,
        client_name: "changed during consent",
        redirect_uris: ["https://client.example/oauth/different-callback"],
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code"],
        response_types: ["code"],
      }), { headers: { "content-type": "application/json" } })) as typeof fetch,
    },
  );
  assert.equal(changedDuringConsent.status, 400);
  assert.match(
    ((await changedDuringConsent.json()) as { error_description?: string }).error_description || "",
    /no longer matches/,
  );

  const stored = await store.getClient(clientId);
  assert.equal(stored?.client_name, "CIMD test client");
  assert.deepEqual(stored?.redirect_uris, [redirect]);

  const substituted = await handleAuthorize(request, store, "https://cp.test", {
    principal: { id: "prin_owner", tenant_id: "ten_default" },
    fetchClientMetadata: (async () => new Response(JSON.stringify({
      client_id: "https://attacker.example/client.json",
      client_name: "substitute",
      redirect_uris: [redirect],
    }), { headers: { "content-type": "application/json" } })) as typeof fetch,
  });
  assert.equal(substituted.status, 401);
  assert.equal(((await substituted.json()) as { error: string }).error, "unauthorized_client");

  let redirectFetches = 0;
  const redirected = await handleAuthorize(request, store, "https://cp.test", {
    principal: { id: "prin_owner", tenant_id: "ten_default" },
    fetchClientMetadata: (async () => {
      redirectFetches += 1;
      return new Response(null, {
        status: 302,
        headers: { location: "https://attacker.example/client.json" },
      });
    }) as typeof fetch,
  });
  assert.equal(redirected.status, 401);
  assert.equal(redirectFetches, 1);
  assert.equal(((await redirected.json()) as { error: string }).error, "unauthorized_client");
});

test("CIMD negotiates the plural token auth capability list over the legacy preference", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const clientId = "https://chatgpt.com/oauth/client.json";
  const redirect = "https://chatgpt.com/connector_platform_oauth_redirect";
  const request = new Request(
    `https://cp.test/oauth/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirect,
      scope: "ownmesh.read offline_access",
      code_challenge: "A".repeat(43),
      code_challenge_method: "S256",
    })}&resource=${encodeURIComponent("https://cp.test/mcp")}`,
  );

  const currentChatGptMetadata = {
    client_id: clientId,
    client_name: "ChatGPT",
    redirect_uris: [redirect],
    token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
    token_endpoint_auth_method: "private_key_jwt",
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    jwks_uri: "https://chatgpt.com/oauth/jwks.json",
  };
  const accepted = await handleAuthorize(request, store, "https://cp.test", {
    principal: { id: "prin_owner", tenant_id: "ten_default" },
    fetchClientMetadata: (async () => new Response(JSON.stringify(currentChatGptMetadata), {
      headers: { "content-type": "application/json" },
    })) as typeof fetch,
  });
  assert.equal(accepted.status, 200);
  assert.deepEqual((await store.getClient(clientId))?.redirect_uris, [redirect]);

  const noPublicIntersection = await handleAuthorize(request, store, "https://cp.test", {
    principal: { id: "prin_owner", tenant_id: "ten_default" },
    fetchClientMetadata: (async () => new Response(JSON.stringify({
      ...currentChatGptMetadata,
      token_endpoint_auth_methods_supported: ["private_key_jwt"],
      token_endpoint_auth_method: "none",
    }), { headers: { "content-type": "application/json" } })) as typeof fetch,
  });
  assert.equal(noPublicIntersection.status, 401);
  assert.equal(((await noPublicIntersection.json()) as { error: string }).error, "unauthorized_client");
});

test("CIMD URL policy rejects local/private identifiers and OAuth responses include RFC 9207 iss", async () => {
  for (const value of [
    "http://client.example/client.json",
    "https://localhost/client.json",
    "https://127.0.0.1/client.json",
    "https://10.0.0.1/client.json",
    "https://169.254.169.254/client.json",
    "https://100.64.0.1/client.json",
    "https://192.0.2.1/client.json",
    "https://198.51.100.1/client.json",
    "https://203.0.113.1/client.json",
    "https://[::1]/client.json",
    "https://client.example/",
  ]) assert.equal(isAllowedCimdClientId(value), false, value);
  assert.equal(isAllowedCimdClientId("https://client.example/oauth/client.json"), true);

  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_iss",
    tenant_id: "ten_default",
    client_name: "issuer test",
    redirect_uris: ["https://client.example/callback"],
    created_at: new Date().toISOString(),
  });
  const response = await handleAuthorize(
    new Request(`https://cp.test/oauth/authorize?${new URLSearchParams({
      response_type: "code",
      client_id: "client_iss",
      redirect_uri: "https://client.example/callback",
      scope: "ownmesh.read",
      code_challenge: "A".repeat(43),
      code_challenge_method: "S256",
      auto: "1",
    })}&resource=${encodeURIComponent("https://cp.test/mcp")}`),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" }, allowDevBypass: true },
  );
  assert.equal(response.status, 302);
  const location = new URL(response.headers.get("location")!);
  assert.equal(location.searchParams.get("iss"), "https://cp.test");
});

test("DCR application_type is validated without breaking legacy registrations", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const token = await store.issueTokens("client_admin", "prin_dev", "ownmesh.device");
  const register = (body: Record<string, unknown>) => handleRegister(
    new Request("https://cp.test/oauth/register", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${token.access_token}` },
      body: JSON.stringify(body),
    }),
    store,
    { allowDynamicRegistration: true },
  );
  assert.equal((await register({
    client_name: "native mismatch",
    redirect_uris: ["https://client.example/callback"],
    application_type: "native",
  })).status, 400);
  assert.equal((await register({
    client_name: "web mismatch",
    redirect_uris: ["http://127.0.0.1/callback"],
    application_type: "web",
  })).status, 400);
  assert.equal((await register({
    client_name: "legacy public",
    redirect_uris: ["https://client.example/callback"],
  })).status, 201);
});

test("AS metadata advertises only token_endpoint_auth_method none", () => {
  const meta = oauthMetadata("https://cp.test") as {
    token_endpoint_auth_methods_supported: string[];
    client_id_metadata_document_supported: boolean;
    authorization_response_iss_parameter_supported: boolean;
  };
  assert.deepEqual(meta.token_endpoint_auth_methods_supported, ["none"]);
  assert.equal(meta.client_id_metadata_document_supported, true);
  assert.equal(meta.authorization_response_iss_parameter_supported, true);
  assert.equal(meta.token_endpoint_auth_methods_supported.length, 1);
  for (const method of [
    "client_secret_post",
    "client_secret_basic",
    "client_secret_jwt",
    "private_key_jwt",
  ]) {
    assert.equal(
      meta.token_endpoint_auth_methods_supported.includes(method),
      false,
      `must not advertise ${method}`,
    );
  }
});

test("Issue #198: generic CIMD client consent never claims ChatGPT", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_claude_like",
    tenant_id: "ten_default",
    client_name: "Claude Code",
    redirect_uris: ["http://127.0.0.1:53127/callback"],
    created_at: new Date().toISOString(),
  });
  const res = await handleAuthorize(
    new Request(
      "https://cp.test/oauth/authorize?response_type=code&client_id=client_claude_like&redirect_uri=http://127.0.0.1:53127/callback&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256&scope=ownmesh.read&resource=https%3A%2F%2Fcp.test%2Fmcp",
    ),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" } },
  );
  assert.equal(res.status, 200);
  const page = await res.text();
  assert.match(page, /Claude Code/);
  assert.doesNotMatch(page, /ChatGPT/);
  // Provenance + exact redirect host/port are shown separately, with a
  // loopback warning per MCP localhost guidance.
  assert.match(page, /127\.0\.0\.1/);
  assert.match(page, /53127/);
  assert.match(page, /registered|CIMD/);
  assert.match(page, /Loopback redirect/);
});

test("Issue #198: ChatGPT CIMD consent keeps accurate ChatGPT copy", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const clientId = "https://chatgpt.com/oauth/client.json";
  const redirect = "https://chatgpt.com/connector_platform_oauth_redirect";
  const fetchClientMetadata: typeof fetch = async (input) => {
    assert.equal(String(input), clientId);
    return Response.json({ client_id: clientId, client_name: "ChatGPT", redirect_uris: [redirect], token_endpoint_auth_method: "none" });
  };
  const res = await handleAuthorize(
    new Request(
      `https://cp.test/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirect)}&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256&scope=ownmesh.read&resource=${encodeURIComponent("https://cp.test/mcp")}`,
    ),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" }, fetchClientMetadata },
  );
  assert.equal(res.status, 200);
  const page = await res.text();
  assert.match(page, /ChatGPT stateless/);
  assert.match(page, /Authorize ChatGPT/);
});

test("Issue #198: consent helpers bound names and classify provenance", () => {
  assert.equal(consentDisplayName("Claude Code", "https://claude.ai/oauth/x"), "Claude Code");
  assert.equal(consentDisplayName("", "https://claude.ai/oauth/x"), "claude.ai");
  assert.equal(consentDisplayName(undefined, "client_opaque_123"), "client_opaque_123");
  // Control characters stripped, length bounded.
  assert.equal(consentDisplayName("a<b>\u0000c".repeat(30), "fallback"), "a<b>c".repeat(30).slice(0, 64));
  // Untrusted HTML is escaped at render (helper returns raw bounded string).
  assert.ok(consentDisplayName("<script>", "x").includes("<script>"));
  assert.equal(consentClientProvenance("https://chatgpt.com/oauth/client.json", "https://chatgpt.com/connector_platform_oauth_redirect"), "chatgpt");
  assert.equal(consentClientProvenance("https://claude.ai/oauth/claude-code-client-metadata", "http://127.0.0.1:53127/callback"), "cimd");
  assert.equal(consentClientProvenance("client_opaque_123", "https://client.example/callback"), "registered");
  assert.equal(isLoopbackRedirectUri("http://127.0.0.1:53127/callback"), true);
  assert.equal(isLoopbackRedirectUri("http://localhost:8080/callback"), true);
  assert.equal(isLoopbackRedirectUri("https://client.example/callback"), false);
});

test("Issue #197: loopback ephemeral ports match, everything else stays exact", () => {
  // CIMD portless declaration accepts an ephemeral runtime port.
  assert.equal(redirectMatchesRegistration("http://127.0.0.1/callback", "http://127.0.0.1:53127/callback"), true);
  assert.equal(redirectMatchesRegistration("http://localhost/callback", "http://localhost:49231/callback"), true);
  assert.equal(redirectMatchesRegistration("http://[::1]/callback", "http://[::1]:51234/callback"), true);
  // Same port still matches (byte-exact fast path).
  assert.equal(redirectMatchesRegistration("http://127.0.0.1:8750/callback", "http://127.0.0.1:8750/callback"), true);
  // Different path / query / scheme / host are rejected.
  assert.equal(redirectMatchesRegistration("http://127.0.0.1/callback", "http://127.0.0.1:53127/other"), false);
  assert.equal(redirectMatchesRegistration("http://127.0.0.1/callback?a=1", "http://127.0.0.1:53127/callback"), false);
  assert.equal(redirectMatchesRegistration("http://127.0.0.1/callback", "https://127.0.0.1:53127/callback"), false);
  assert.equal(redirectMatchesRegistration("http://127.0.0.1/callback", "http://localhost:53127/callback"), false);
  assert.equal(redirectMatchesRegistration("http://127.0.0.1/callback", "http://127.0.0.1:53127/callback#frag"), false);
  // HTTPS never gets port-wildcard behavior.
  assert.equal(redirectMatchesRegistration("https://client.example/callback", "https://client.example:8443/callback"), false);
  assert.equal(redirectMatchesRegistration("https://client.example/callback", "https://evil.example/callback"), false);
  // userinfo never matches.
  assert.equal(redirectMatchesRegistration("http://127.0.0.1/callback", "http://user@127.0.0.1:53127/callback"), false);
  assert.equal(redirectMatchesAny(["https://a.example/cb", "http://127.0.0.1/callback"], "http://127.0.0.1:53127/callback"), true);
  assert.equal(redirectMatchesAny(["https://a.example/cb"], "http://127.0.0.1:53127/callback"), false);
});

test("Issue #197: CIMD Claude Code ephemeral port completes authorize without fixed port", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const clientId = "https://claude.ai/oauth/claude-code-client-metadata";
  const fetchClientMetadata = (async () => new Response(JSON.stringify({
    client_id: clientId,
    client_name: "Claude Code",
    redirect_uris: ["http://127.0.0.1/callback", "http://localhost/callback"],
    token_endpoint_auth_method: "none",
  }), { headers: { "content-type": "application/json" } })) as typeof fetch;
  const res = await handleAuthorize(
    new Request(
      `https://cp.test/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent("http://127.0.0.1:53127/callback")}&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256&scope=ownmesh.read&resource=${encodeURIComponent("https://cp.test/mcp")}`,
    ),
    store,
    "https://cp.test",
    {
      principal: { id: "prin_owner", tenant_id: "ten_default" },
      fetchClientMetadata,
    },
  );
  assert.equal(res.status, 200);
  const page = await res.text();
  assert.match(page, /Claude Code/);
  assert.match(page, /53127/);
  // Token exchange still requires the exact runtime URI bound to the code.
  const txMatch = /name="transaction_id" value="([^"]+)"/.exec(page);
  const csrfMatch = /name="csrf_token" value="([^"]+)"/.exec(page);
  assert.ok(txMatch?.[1] && csrfMatch?.[1]);
  const approve = await handleAuthorize(
    new Request(`https://cp.test/oauth/authorize?decision=approve&transaction_id=${txMatch![1]}&csrf_token=${csrfMatch![1]}&resource=${encodeURIComponent("https://cp.test/mcp")}`, { method: "POST" }),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" }, fetchClientMetadata },
  );
  assert.equal(approve.status, 302);
  const code = new URL(approve.headers.get("location")!).searchParams.get("code")!;
  assert.ok(code);
  // Wrong port at redemption must fail (exact binding, no wildcard).
  const badRedeem = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:9999/callback",
        client_id: clientId,
        code_verifier: "0123456789012345678901234567890123456789013",
        resource: "https://cp.test/mcp",}),
    }),
    store,
  );
  assert.equal(badRedeem.status, 400);
});

test("Issue #195: resource binding is required and enforced end to end", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_res",
    tenant_id: "ten_default",
    client_name: "res-test",
    redirect_uris: ["http://127.0.0.1:8750/callback"],
    created_at: new Date().toISOString(),
  });
  const verifierRes = "0123456789012345678901234567890123456789013";
  const challengeRes = await pkceS256Challenge(verifierRes);
  const base = `https://cp.test/oauth/authorize?response_type=code&client_id=client_res&redirect_uri=${encodeURIComponent("http://127.0.0.1:8750/callback")}&code_challenge=${challengeRes}&code_challenge_method=S256&scope=${encodeURIComponent("ownmesh.read offline_access")}`;
  // Missing resource is rejected.
  const missing = await handleAuthorize(
    new Request(base),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" } },
  );
  assert.equal(missing.status, 400);
  assert.equal(((await missing.json()) as { error: string }).error, "invalid_target");
  // Wrong audience is rejected.
  const wrongAud = await handleAuthorize(
    new Request(`${base}&resource=${encodeURIComponent("https://cp.test/other")}`),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" } },
  );
  assert.equal(wrongAud.status, 400);
  // Matching canonical succeeds.
  const ok = await handleAuthorize(
    new Request(`${base}&resource=${encodeURIComponent("https://cp.test/mcp")}`),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" } },
  );
  assert.equal(ok.status, 200);
  const page = await ok.text();
  const tx = /name="transaction_id" value="([^"]+)"/.exec(page)?.[1]!;
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(page)?.[1]!;
  const approve = await handleAuthorize(
    new Request(`https://cp.test/oauth/authorize?decision=approve&transaction_id=${tx}&csrf_token=${csrf}`, { method: "POST" }),
    store,
    "https://cp.test",
    { principal: { id: "prin_owner", tenant_id: "ten_default" } },
  );
  assert.equal(approve.status, 302);
  const code = new URL(approve.headers.get("location")!).searchParams.get("code")!;
  // Token exchange without resource fails.
  const noRes = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:8750/callback",
        client_id: "client_res",
        code_verifier: "0123456789012345678901234567890123456789013",
      }),
    }),
    store,
  );
  assert.equal(noRes.status, 400);
  // Token exchange with different resource fails without burning the code.
  const diffRes = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:8750/callback",
        client_id: "client_res",
        code_verifier: "0123456789012345678901234567890123456789013",
        resource: "https://cp.test/other",
      }),
    }),
    store,
  );
  assert.equal(diffRes.status, 400);
  // Matching resource redeems and binds the token.
  const good = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "http://127.0.0.1:8750/callback",
        client_id: "client_res",
        code_verifier: "0123456789012345678901234567890123456789013",
        resource: "https://cp.test/mcp",
      }),
    }),
    store,
  );
  assert.equal(good.status, 200);
  const tok = (await good.json()) as { access_token: string; refresh_token?: string; scope: string };
  const stored = await store.getAccess(tok.access_token);
  assert.equal(stored?.resource, "https://cp.test/mcp");
  // Refresh preserves the audience and rejects switching it.
  const switchAud = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: "client_res",
        refresh_token: tok.refresh_token!,
        resource: "https://cp.test/other",
      }),
    }),
    store,
  );
  assert.equal(switchAud.status, 400);
  const rotated = await handleToken(
    new Request("https://cp.test/oauth/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "refresh_token", client_id: "client_res",
        refresh_token: tok.refresh_token!,
        resource: "https://cp.test/mcp",
      }),
    }),
    store,
  );
  assert.equal(rotated.status, 200);
  const tok2 = (await rotated.json()) as { access_token: string };
  assert.equal((await store.getAccess(tok2.access_token))?.resource, "https://cp.test/mcp");
});

test("Issue #195: canonical resource normalization and MCP audience gate", async () => {
  assert.equal(canonicalMcpResource("https://cp.test"), "https://cp.test/mcp");
  assert.equal(canonicalMcpResource("https://cp.test/"), "https://cp.test/mcp");
  assert.equal(normalizeOAuthResource("https://cp.test/mcp", "https://cp.test"), "https://cp.test/mcp");
  assert.equal(normalizeOAuthResource("https://cp.test/mcp/", "https://cp.test"), null);
  assert.equal(normalizeOAuthResource("https://cp.test/other", "https://cp.test"), null);
  assert.equal(normalizeOAuthResource("https://evil.test/mcp", "https://cp.test"), null);
  assert.equal(normalizeOAuthResource("", "https://cp.test"), null);
  assert.equal(normalizeOAuthResource(null, "https://cp.test"), null);
  // Protected Resource Metadata matches the enforced value.
  const { protectedResourceMetadata } = await import("./oauth.ts");
  assert.equal(protectedResourceMetadata("https://cp.test/mcp", "https://cp.test").resource, "https://cp.test/mcp");
  // A token minted for another audience is rejected at /mcp.
  const { handleMcp, OperationTracker } = await import("./mcp.ts");
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_aud",
    tenant_id: "ten_default",
    client_name: "aud",
    redirect_uris: ["https://client.example/callback"],
    created_at: new Date().toISOString(),
  });
  const bad = await store.issueTokens("client_aud", "prin_dev", "ownmesh.read ownmesh.device", undefined, undefined, undefined, "https://cp.test/other");
  const res = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${bad.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "ownmesh_list_devices", arguments: {} } }),
    }),
    store,
    new URL("https://cp.test/mcp"),
    undefined,
    { issuer: "https://cp.test", tracker: new OperationTracker() },
  );
  assert.equal(res.status, 401);
  // Unbound legacy tokens stay usable (compat until reauthorization).
  const legacy = await store.issueTokens("client_aud", "prin_dev", "ownmesh.read ownmesh.device");
  const legacyRes = await handleMcp(
    new Request("https://cp.test/mcp", {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${legacy.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    }),
    store,
    new URL("https://cp.test/mcp"),
    undefined,
    { issuer: "https://cp.test", tracker: new OperationTracker() },
  );
  assert.equal(legacyRes.status, 200);
});

test("Issue #195: device flow binds resource where supplied, stays compat otherwise", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  await store.putClient({
    client_id: "client_devflow",
    tenant_id: "ten_default",
    client_name: "devflow",
    redirect_uris: ["https://client.example/callback"],
    created_at: new Date().toISOString(),
  });
  const form = (params: Record<string, string>) => new Request("https://cp.test/oauth/device_authorization", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params),
  });
  // Invalid resource is rejected without creating a code.
  const bad = await handleDeviceAuthorization(
    form({ client_id: "client_devflow", scope: "ownmesh.read", resource: "https://cp.test/other" }),
    store,
    "https://cp.test",
  );
  assert.equal(bad.status, 400);
  // Bound device code carries its audience.
  const ok = await handleDeviceAuthorization(
    form({ client_id: "client_devflow", scope: "ownmesh.read", resource: "https://cp.test/mcp" }),
    store,
    "https://cp.test",
  );
  assert.equal(ok.status, 200);
  const dc = (await ok.json()) as { device_code: string; user_code: string };
  assert.equal((await store.getDeviceCode(dc.device_code))?.resource, "https://cp.test/mcp");
  // Unbound device authorization stays usable (migration compat).
  const plain = await handleDeviceAuthorization(
    form({ client_id: "client_devflow", scope: "ownmesh.read" }),
    store,
    "https://cp.test",
  );
  assert.equal(plain.status, 200);
  const plainDc = (await plain.json()) as { device_code: string };
  assert.equal(await store.getDeviceCode(plainDc.device_code).then((r) => r?.resource), undefined);
  // Bound code exchange requires the same resource and binds the token.
  await store.ensurePrincipal("prin_devflow", "prin_devflow");
  assert.equal(await store.approveDeviceCode(dc.user_code, "prin_devflow"), true);
  const tokenForm = (params: Record<string, string>) => new Request("https://cp.test/oauth/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(params),
  });
  const mismatch = await handleToken(
    tokenForm({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: dc.device_code,
      client_id: "client_devflow",
      resource: "https://cp.test/other",
    }),
    store,
  );
  assert.equal(mismatch.status, 400);
  const exchanged = await handleToken(
    tokenForm({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: dc.device_code,
      client_id: "client_devflow",
      resource: "https://cp.test/mcp",
    }),
    store,
  );
  assert.equal(exchanged.status, 200);
  const exchangedBody = (await exchanged.json()) as { access_token: string };
  assert.equal((await store.getAccess(exchangedBody.access_token))?.resource, "https://cp.test/mcp");
});
