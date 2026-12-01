import assert from "node:assert/strict";
import test from "node:test";
import { sqliteStore } from "./__tests__/owner-harness.ts";
import worker, { __setTestStore } from "./index.ts";
import {
  chatGptOAuthPair,
  handleChatGptConnector,
  handleOwnerLogin,
  handleOwnerPasskeyOptions,
  handleOwnerPasskeyRegistrationOptions,
  parseApprovalSelection,
  approvalSetCommitment,
  safeReturnTo,
} from "./owner-auth.ts";
import {
  OWNER,
  hasApprovalPresence,
  hasManagePresence,
  issueApprovalPresence,
  issueManagePresence,
  newOwnerSession,
  ownerSessionCookie as signSessionCookie,
  ownerSessionFromRequest,
  sameOriginBrowserPost,
  type OwnerSession,
} from "./owner-session.ts";
import { MemoryStore, type ControlPlaneStore } from "./store.ts";
import { sha256Hex } from "./util.ts";

const ISSUER = "https://ownmesh.example";
const OWNER_CODE = "own_0123456789abcdefghijklmnopqrstuv";
const SESSION_SECRET = "session-secret-with-at-least-thirty-two-bytes";
const CALLBACK = "https://chatgpt.com/connector/oauth/b6NcEskp3DnC";
const CLIENT_ID = "client_chatgpt_b6nceskp3dnc";
const CREDENTIAL_ID = "Y3JlZGVudGlhbF9vd25lcg";
const ctx = {} as ExecutionContext;

async function env() {
  return {
    OAUTH_ISSUER: ISSUER,
    SESSION_SECRET,
    OWNER_TOKEN_HASH: await sha256Hex(OWNER_CODE),
  };
}

function jsonRequest(path: string, body: Record<string, unknown>): Request {
  return new Request(`${ISSUER}${path}`, {
    method: "POST",
    headers: { origin: ISSUER, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

async function seedPasskey(store: ControlPlaneStore): Promise<void> {
  await store.ensureBootstrap();
  await store.ensurePrincipal("prin_owner", "Owner", "human", "ten_default");
  assert.equal(await store.owner.putInitialPasskey({
    credential_id: CREDENTIAL_ID,
    principal_id: "prin_owner",
    webauthn_user_id: "d2ViYXV0aG5fb3duZXJfaWQ",
    rp_id: "ownmesh.example",
    label: "",
    public_key: new Uint8Array(64).fill(7),
    counter: 0,
    transports: ["internal"],
    device_type: "multiDevice",
    backed_up: true,
    created_at: new Date().toISOString(),
  }), true);
}

/** A live server-side owner session row and the cookie naming it. */
async function ownerSession(store: ControlPlaneStore): Promise<{ cookie: string; session: OwnerSession }> {
  if (!(await store.owner.getPasskey(CREDENTIAL_ID))) await seedPasskey(store);
  const record = await store.owner.createSession(newOwnerSession(new Request(ISSUER), CREDENTIAL_ID));
  assert.ok(record);
  const cookie = (await signSessionCookie(await env(), ISSUER, record)).split(";", 1)[0]!;
  return { cookie, session: { principal: OWNER, sessionId: record.id, credentialId: CREDENTIAL_ID } };
}

async function ownerSessionCookie(store: ControlPlaneStore): Promise<string> {
  return (await ownerSession(store)).cookie;
}

test("one-time owner code claims exactly one passkey registration ceremony", async () => {
  const store = new MemoryStore();
  const authEnv = await env();
  const page = await handleOwnerLogin(new Request(`${ISSUER}/login`), store, ISSUER, authEnv);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /Create owner passkey/);

  const denied = await handleOwnerPasskeyRegistrationOptions(
    jsonRequest("/auth/passkey/register/options", { owner_code: `${OWNER_CODE}x`, return_to: "/connect/chatgpt" }),
    store,
    ISSUER,
    authEnv,
  );
  assert.equal(denied.status, 401);

  const accepted = await handleOwnerPasskeyRegistrationOptions(
    jsonRequest("/auth/passkey/register/options", { owner_code: OWNER_CODE, return_to: "/connect/chatgpt" }),
    store,
    ISSUER,
    authEnv,
  );
  assert.equal(accepted.status, 200);
  assert.match(accepted.headers.get("set-cookie") || "", /__Host-ownmesh_passkey=pkr_[0-9a-f]{32}/);
  const result = await accepted.json() as { options: { rp: { id: string }; authenticatorSelection: { userVerification: string } } };
  assert.equal(result.options.rp.id, "ownmesh.example");
  assert.equal(result.options.authenticatorSelection.userVerification, "required");
  assert.equal(JSON.stringify([...store.owner.challenges.values()]).includes(OWNER_CODE), false);

  // #327: random ceremony ids, so nobody can squat a fixed one; the first-passkey
  // insert stays compare-and-set in the store.
  const concurrent = await handleOwnerPasskeyRegistrationOptions(
    jsonRequest("/auth/passkey/register/options", { owner_code: OWNER_CODE }),
    store,
    ISSUER,
    authEnv,
  );
  assert.equal(concurrent.status, 200);
  assert.equal(store.owner.challenges.size, 2);
});

test("registered owner signs in with only the stored passkey", async () => {
  const store = new MemoryStore();
  await seedPasskey(store);
  const authEnv = await env();
  const page = await handleOwnerLogin(new Request(`${ISSUER}/login`), store, ISSUER, authEnv);
  assert.match(await page.text(), /Sign in with passkey/);

  const options = await handleOwnerPasskeyOptions(
    jsonRequest("/auth/passkey/options", { return_to: "/connect/chatgpt" }),
    store,
    ISSUER,
    authEnv,
  );
  assert.equal(options.status, 200);
  const body = await options.json() as { options: { allowCredentials: Array<{ id: string }> } };
  assert.deepEqual(body.options.allowCredentials.map((item) => item.id), [CREDENTIAL_ID]);
  assert.equal(store.owner.challenges.size, 1);
});

test("owner login localizes the primary passkey and recovery guidance", async () => {
  const store = new MemoryStore();
  await seedPasskey(store);
  const page = await handleOwnerLogin(
    new Request(`${ISSUER}/login`, { headers: { "accept-language": "ja-JP" } }),
    store,
    ISSUER,
    await env(),
  );
  const body = await page.text();
  assert.match(body, /<html lang="ja-JP">/);
  assert.match(body, /パスキーでサインイン/);
  assert.match(body, /ownmesh login --device/);
  assert.match(body, /reset-passkey/);
});

test("SQL passkey challenge is one-time and initial credential is insert-once", async () => {
  const { store } = sqliteStore();
  await store.ensureBootstrap();
  await store.ensurePrincipal("prin_owner", "Owner", "human", "ten_default");
  const challenge = {
    id: "pkr_0123456789abcdef",
    kind: "register" as const,
    challenge: "0123456789abcdef0123456789abcdef",
    webauthn_user_id: "d2ViYXV0aG5fb3duZXJfaWQ",
    return_to: "/connect/chatgpt",
    expires_at: Date.now() + 60_000,
    created_at: new Date().toISOString(),
  };
  assert.equal(await store.owner.putChallenge(challenge), true);
  assert.equal(await store.owner.putChallenge(challenge), false);
  assert.equal(await store.owner.takeChallenge(challenge.id, "authenticate"), null);
  assert.equal((await store.owner.takeChallenge(challenge.id, "register"))?.challenge, challenge.challenge);
  assert.equal(await store.owner.takeChallenge(challenge.id, "register"), null);

  const passkey = {
    credential_id: CREDENTIAL_ID,
    principal_id: "prin_owner",
    webauthn_user_id: challenge.webauthn_user_id,
    rp_id: "ownmesh.example",
    label: "",
    public_key: new Uint8Array(64).fill(9),
    counter: 0,
    transports: ["internal"],
    device_type: "multiDevice" as const,
    backed_up: true,
    created_at: new Date().toISOString(),
  };
  assert.equal(await store.owner.putInitialPasskey(passkey), true);
  assert.equal(await store.owner.putInitialPasskey({ ...passkey, credential_id: `${CREDENTIAL_ID}x` }), false);
  assert.equal(await store.owner.webauthnUserId("prin_owner"), challenge.webauthn_user_id);
  assert.deepEqual((await store.owner.getPasskey(CREDENTIAL_ID))?.public_key, passkey.public_key);
  assert.equal(await store.owner.updatePasskeyUsage(CREDENTIAL_ID, 0, 1, "multiDevice", true), true);
  assert.equal(await store.owner.updatePasskeyUsage(CREDENTIAL_ID, 0, 2, "multiDevice", true), false);
});

test("owner session is a live D1 row bound to the issuer and the signature", async () => {
  const store = new MemoryStore();
  const authEnv = await env();
  const { cookie, session } = await ownerSession(store);
  const read = (value: string, issuer = ISSUER) =>
    ownerSessionFromRequest(new Request(`${ISSUER}/`, { headers: { cookie: value } }), store, authEnv, issuer);
  assert.equal((await read(cookie))?.principal.id, "prin_owner");
  assert.equal(await read(`${cookie}x`), null);
  assert.equal(await read(cookie, "https://other.example"), null);
  await store.owner.revokeSession(session.sessionId);
  assert.equal(await read(cookie), null, "a revoked row ends the cookie");
});

test("approval presence is short-lived, signed, and bound to one operation and one session", async () => {
  const store = new MemoryStore();
  const authEnv = await env();
  const { session } = await ownerSession(store);
  const setCookie = await issueApprovalPresence(authEnv, ISSUER, session, { kind: "operation", operationId: "op_alpha_123" });
  assert.ok(setCookie);
  const cookie = setCookie!.split(";", 1)[0]!;
  const request = new Request(`${ISSUER}/approve?operation_id=op_alpha_123`, { headers: { cookie } });
  const check = (req: Request, operationId: string, owner = session) =>
    hasApprovalPresence(req, authEnv, ISSUER, owner, { kind: "operation", operationId });
  assert.equal(await check(request, "op_alpha_123"), true);
  assert.equal(await check(request, "op_beta_456"), false);
  const other = await ownerSession(store);
  assert.equal(await check(request, "op_alpha_123", other.session), false, "presence belongs to its session");

  const signatureStart = cookie.lastIndexOf(".") + 1;
  const replacement = cookie[signatureStart] === "A" ? "B" : "A";
  const tampered = `${cookie.slice(0, signatureStart)}${replacement}${cookie.slice(signatureStart + 1)}`;
  assert.equal(await check(new Request(`${ISSUER}/approve`, { headers: { cookie: tampered } }), "op_alpha_123"), false);
});

test("batch approval presence is bound to a server-side set commitment, not v1 operation_id", async () => {
  const store = new MemoryStore();
  const authEnv = await env();
  const { session } = await ownerSession(store);
  const hashA = "a".repeat(64);
  const hashB = "b".repeat(64);
  const commitment = await approvalSetCommitment([
    { operation_id: "op_beta", payload_hash: hashB },
    { operation_id: "op_alpha", payload_hash: hashA },
  ]);
  assert.ok(commitment);
  const sortedSame = await approvalSetCommitment([
    { operation_id: "op_alpha", payload_hash: hashA },
    { operation_id: "op_beta", payload_hash: hashB },
  ]);
  assert.equal(commitment, sortedSame);

  const setCookie = await issueApprovalPresence(authEnv, ISSUER, session, { kind: "commitment", commitment: commitment! });
  const request = new Request(`${ISSUER}/approve?ids=op_alpha&ids=op_beta`, { headers: { cookie: setCookie!.split(";", 1)[0]! } });
  assert.equal(await hasApprovalPresence(request, authEnv, ISSUER, session, { kind: "commitment", commitment: commitment! }), true);
  const other = await approvalSetCommitment([
    { operation_id: "op_alpha", payload_hash: hashA },
    { operation_id: "op_gamma", payload_hash: hashB },
  ]);
  assert.equal(await hasApprovalPresence(request, authEnv, ISSUER, session, { kind: "commitment", commitment: other! }), false);
  assert.equal(await hasApprovalPresence(request, authEnv, ISSUER, session, { kind: "operation", operationId: "op_alpha" }), false);

  const v1 = await issueApprovalPresence(authEnv, ISSUER, session, { kind: "operation", operationId: "op_alpha" });
  const v1Request = new Request(`${ISSUER}/approve?ids=op_alpha`, { headers: { cookie: v1!.split(";", 1)[0]! } });
  assert.equal(await hasApprovalPresence(v1Request, authEnv, ISSUER, session, { kind: "commitment", commitment: commitment! }), false);
});

test("approval and manage presence never stand in for each other", async () => {
  const store = new MemoryStore();
  const authEnv = await env();
  const { session } = await ownerSession(store);
  const value = (setCookie: string) => setCookie.slice(setCookie.indexOf("=") + 1, setCookie.indexOf(";"));
  const approve = value((await issueApprovalPresence(authEnv, ISSUER, session, { kind: "operation", operationId: "op_x" }))!);
  const manage = value(await issueManagePresence(authEnv, ISSUER, session));
  const withCookie = (cookie: string) => new Request(`${ISSUER}/`, { headers: { cookie } });
  assert.equal(await hasManagePresence(withCookie(`__Host-ownmesh_manage=${manage}`), authEnv, ISSUER, session), true);
  assert.equal(await hasManagePresence(withCookie(`__Host-ownmesh_manage=${approve}`), authEnv, ISSUER, session), false);
  const binding = { kind: "operation" as const, operationId: "op_x" };
  assert.equal(await hasApprovalPresence(withCookie(`__Host-ownmesh_presence=${approve}`), authEnv, ISSUER, session, binding), true);
  assert.equal(await hasApprovalPresence(withCookie(`__Host-ownmesh_presence=${manage}`), authEnv, ISSUER, session, binding), false);
});

test("return_to accepts only same-origin paths, checked after URL normalization", () => {
  for (const raw of ["/.//evil.example", "/..//evil.example", "/a/../..//evil.example", "//evil.example", "/\\evil.example", "https://evil.example/", "/ok\nx"]) {
    assert.equal(safeReturnTo(raw, ISSUER), "/approve", raw);
  }
  assert.equal(safeReturnTo("/approve?operation_id=op_a", ISSUER), "/approve?operation_id=op_a");
  assert.equal(safeReturnTo("/settings/./passkeys", ISSUER), "/settings/passkeys");
});

test("approval URL selection rejects mixed operation_id and ids and canonicalizes batch membership", () => {
  assert.equal(parseApprovalSelection(new URL(`${ISSUER}/approve`)).kind, "list");
  assert.deepEqual(parseApprovalSelection(new URL(`${ISSUER}/approve?operation_id=op_alpha`)), {
    kind: "single",
    operationId: "op_alpha",
  });
  const batch = parseApprovalSelection(new URL(`${ISSUER}/approve?ids=op_b&ids=op_a&ids=op_b`));
  assert.deepEqual(batch, { kind: "batch", operationIds: ["op_a", "op_b"] });
  assert.equal(
    parseApprovalSelection(new URL(`${ISSUER}/approve?operation_id=op_a&ids=op_b`)).kind,
    "invalid",
  );
  assert.equal(
    (parseApprovalSelection(new URL(`${ISSUER}/approve?ids=${"x".repeat(200)}`)) as { error?: string }).error,
    "invalid ids",
  );
});

test("ordinary owner login reuses its session but fresh approval forces passkey verification", async () => {
  const store = new MemoryStore();
  await seedPasskey(store);
  const authEnv = await env();
  const cookie = await ownerSessionCookie(store);

  const ordinary = await handleOwnerLogin(
    new Request(`${ISSUER}/login?return_to=%2Fconnect%2Fchatgpt`, { headers: { cookie } }),
    store,
    ISSUER,
    authEnv,
  );
  assert.equal(ordinary.status, 302);
  assert.equal(new URL(ordinary.headers.get("location")!, ISSUER).pathname, "/connect/chatgpt");

  const defaultLogin = await handleOwnerLogin(new Request(`${ISSUER}/login`, { headers: { cookie } }), store, ISSUER, authEnv);
  assert.equal(defaultLogin.headers.get("location"), "/approve");

  const fresh = await handleOwnerLogin(
    new Request(
      `${ISSUER}/login?fresh=1&return_to=${encodeURIComponent("/approve?operation_id=op_alpha_123")}`,
      { headers: { cookie } },
    ),
    store,
    ISSUER,
    authEnv,
  );
  assert.equal(fresh.status, 200);
  assert.match(await fresh.text(), /Sign in with passkey/);
});

test("worker approval previews with a session but decides only with fresh presence", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  __setTestStore(store);
  try {
    const authEnv = await env();
    const { cookie, session } = await ownerSession(store);
    // #388: a session may open the page (here: unknown operation -> 404, not a login hop).
    const preview = await worker.fetch(
      new Request(`${ISSUER}/approve?operation_id=op_alpha_123`, { headers: { cookie } }),
      authEnv,
      ctx,
    );
    assert.equal(preview.status, 404);
    const batch = await worker.fetch(
      new Request(`${ISSUER}/approve?ids=op_alpha_123`, { headers: { cookie } }),
      authEnv,
      ctx,
    );
    assert.equal(batch.status, 400, "a batch commitment covers only the approver's pending operations");

    const stalePost = await worker.fetch(
      new Request(`${ISSUER}/approve?operation_id=op_alpha_123`, {
        method: "POST",
        headers: { cookie, origin: ISSUER },
      }),
      authEnv,
      ctx,
    );
    assert.equal(stalePost.status, 401);
    assert.equal((await stalePost.json() as { error?: string }).error, "fresh_authentication_required");

    const presence = await issueApprovalPresence(authEnv, ISSUER, session, { kind: "operation", operationId: "op_alpha_123" });
    assert.ok(presence);
    const authorized = await worker.fetch(
      new Request(`${ISSUER}/approve?operation_id=op_alpha_123`, {
        method: "POST",
        headers: {
          cookie: `${cookie}; ${presence!.split(";", 1)[0]}`,
          origin: ISSUER,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: "decision=approve&transaction_id=apr_missing&csrf_token=csrf_missing",
      }),
      authEnv,
      ctx,
    );
    assert.equal(authorized.status, 400, "presence passes the gate; the unknown transaction fails inside");
    assert.match(authorized.headers.getSetCookie().join("\n"), /__Host-ownmesh_presence=; .*Max-Age=0/, "a decision spends presence");

    let providerRequest: Request | undefined;
    const provider = (fresh: boolean) => ({
      fetch: async (request: Request) => {
        providerRequest = request;
        return Response.json({
          principal_id: "prin_owner",
          tenant_id: "ten_default",
          fresh,
        });
      },
    }) as unknown as Fetcher;

    const staleProvider = await worker.fetch(
      new Request(`${ISSUER}/approve?operation_id=op_alpha_123`),
      { OAUTH_ISSUER: ISSUER, AUTH_PROVIDER: provider(false) },
      ctx,
    );
    assert.equal(staleProvider.status, 401);
    assert.equal((await staleProvider.json() as { error?: string }).error, "fresh_authentication_required");

    const freshProvider = await worker.fetch(
      new Request(`${ISSUER}/approve?operation_id=op_alpha_123`),
      { OAUTH_ISSUER: ISSUER, AUTH_PROVIDER: provider(true) },
      ctx,
    );
    assert.equal(freshProvider.status, 404);
    assert.equal(providerRequest?.headers.get("x-ownmesh-auth-purpose"), "approve");
    assert.equal(providerRequest?.headers.get("x-ownmesh-operation-id"), "op_alpha_123");
    assert.equal(providerRequest?.headers.get("x-ownmesh-require-fresh"), "true");
  } finally {
    __setTestStore(null);
  }
});

test("browser POST origin fallback requires exact same-origin metadata", () => {
  assert.equal(
    sameOriginBrowserPost(new Request(`${ISSUER}/submit`, { headers: { origin: ISSUER } }), ISSUER),
    true,
  );
  assert.equal(
    sameOriginBrowserPost(new Request(`${ISSUER}/submit`, {
      headers: { "sec-fetch-site": "same-origin" },
    }), ISSUER),
    true,
  );
  assert.equal(
    sameOriginBrowserPost(new Request(`${ISSUER}/submit`, {
      headers: { referer: "https://evil.example/form", "sec-fetch-site": "cross-site" },
    }), ISSUER),
    false,
  );
  assert.equal(
    sameOriginBrowserPost(new Request(`${ISSUER}/submit`, {
      headers: { referer: `${ISSUER}/form` },
    }), ISSUER),
    true,
  );
  assert.equal(
    sameOriginBrowserPost(new Request(`${ISSUER}/submit`), ISSUER),
    false,
  );
  assert.equal(
    sameOriginBrowserPost(new Request(`${ISSUER}/submit`, {
      headers: { origin: "null", "sec-fetch-site": "same-origin" },
    }), ISSUER),
    false,
  );
});

test("authenticated owner registers only an exact ChatGPT callback pair", async () => {
  assert.equal(chatGptOAuthPair(CLIENT_ID, CALLBACK), true);
  assert.equal(chatGptOAuthPair(CLIENT_ID, "https://evil.example/connector/oauth/b6NcEskp3DnC"), false);
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const get = await handleChatGptConnector(
    new Request(`${ISSUER}/connect/chatgpt`),
    store,
    ISSUER,
    { id: "prin_owner", tenant_id: "ten_default", display_name: "Owner" },
  );
  const page = await get.text();
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(page)?.[1] || "";
  const csrfCookie = (get.headers.get("set-cookie") || "").split(";", 1)[0]!;
  const crossSite = await handleChatGptConnector(
    new Request(`${ISSUER}/connect/chatgpt`, {
      method: "POST",
      headers: {
        referer: "https://evil.example/connect/chatgpt",
        "sec-fetch-site": "cross-site",
        cookie: csrfCookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ callback: CALLBACK, csrf_token: csrf }),
    }),
    store,
    ISSUER,
    { id: "prin_owner", tenant_id: "ten_default", display_name: "Owner" },
  );
  assert.equal(crossSite.status, 403);
  const post = await handleChatGptConnector(
    new Request(`${ISSUER}/connect/chatgpt`, {
      method: "POST",
      headers: {
        "sec-fetch-site": "same-origin",
        cookie: csrfCookie,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ callback: CALLBACK, csrf_token: csrf }),
    }),
    store,
    ISSUER,
    { id: "prin_owner", tenant_id: "ten_default", display_name: "Owner" },
  );
  assert.equal(post.status, 201);
  assert.deepEqual((await store.getClient(CLIENT_ID))?.redirect_uris, [CALLBACK]);
});

test("ChatGPT OAuth redirects to passkey login then accepts an owner session", async () => {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  __setTestStore(store);
  try {
    const authEnv = await env();
    const authorize = new URL(`${ISSUER}/oauth/authorize`);
    authorize.searchParams.set("response_type", "code");
    authorize.searchParams.set("client_id", CLIENT_ID);
    authorize.searchParams.set("redirect_uri", CALLBACK);
    authorize.searchParams.set("code_challenge", "challenge");
    authorize.searchParams.set("code_challenge_method", "S256");
    authorize.searchParams.set("scope", "ownmesh.read offline_access");
    authorize.searchParams.set("state", "state_1");
    authorize.searchParams.set("resource", `${ISSUER}/mcp`);

    const unauthenticated = await worker.fetch(new Request(authorize), authEnv, ctx);
    assert.equal(unauthenticated.status, 302);
    assert.equal(new URL(unauthenticated.headers.get("location")!).pathname, "/login");

    const consent = await worker.fetch(
      new Request(authorize, { headers: { cookie: await ownerSessionCookie(store) } }),
      authEnv,
      ctx,
    );
    assert.equal(consent.status, 200);
    assert.match(await consent.text(), /<title>Authorize ChatGPT — OwnMesh<\/title>/);
    assert.deepEqual((await store.getClient(CLIENT_ID))?.redirect_uris, [CALLBACK]);
  } finally {
    __setTestStore(null);
  }
});
