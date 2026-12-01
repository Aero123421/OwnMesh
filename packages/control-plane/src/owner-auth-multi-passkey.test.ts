import assert from "node:assert/strict";
import test from "node:test";
import {
  CookieJar,
  ISSUER,
  OWNER_CODE,
  SoftAuthenticator,
  ceremony,
  ownerEnv,
  postJson,
  sqliteStore,
  type Fetch,
} from "./__tests__/owner-harness.ts";
import worker, { __setTestStore } from "./index.ts";
import { MAX_OWNER_CHALLENGES, MAX_OWNER_PASSKEYS, type OwnerAuthChallenge, type OwnerPasskeyRecord } from "./owner-store.ts";
import { MemoryStore, type ControlPlaneStore } from "./store.ts";

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const STORES: Array<[string, () => ControlPlaneStore]> = [
  ["memory", () => new MemoryStore()],
  ["sqlite", () => sqliteStore().store],
];

async function harness(store: ControlPlaneStore, extraEnv: Record<string, unknown> = {}) {
  await store.ensureBootstrap();
  __setTestStore(store);
  const env = await ownerEnv(extraEnv);
  const fetcher: Fetch = (request) => worker.fetch(request, env, ctx);
  return { env, fetcher };
}

/** Owner-code bootstrap through the real endpoints; leaves the jar signed in. */
async function bootstrap(fetcher: Fetch, jar: CookieJar, authenticator: SoftAuthenticator): Promise<void> {
  const registered = await ceremony(fetcher, jar, authenticator, "/auth/passkey/register", "register", {
    owner_code: OWNER_CODE,
    return_to: "/settings/passkeys",
  });
  assert.equal(registered.status, 200, await registered.clone().text());
  assert.ok(jar.get("__Host-ownmesh_owner"));
}

async function get(fetcher: Fetch, jar: CookieJar, path: string): Promise<Response> {
  return jar.absorb(await fetcher(new Request(`${ISSUER}${path}`, { headers: { cookie: jar.header() } })));
}

async function stepUp(fetcher: Fetch, jar: CookieJar, authenticator: SoftAuthenticator): Promise<void> {
  const verified = await ceremony(fetcher, jar, authenticator, "/auth/passkey/manage/step-up", "authenticate");
  assert.equal(verified.status, 200, await verified.clone().text());
  assert.ok(jar.get("__Host-ownmesh_manage"));
}

function passkey(index: number, webauthnUserId: string, rpId = "ownmesh.example"): OwnerPasskeyRecord {
  return {
    credential_id: `credential_${String(index).padStart(12, "0")}`,
    principal_id: "prin_owner",
    webauthn_user_id: webauthnUserId,
    rp_id: rpId,
    label: `key ${index}`,
    public_key: new Uint8Array(64).fill(index),
    counter: 0,
    transports: ["internal"],
    device_type: "singleDevice",
    backed_up: false,
    created_at: new Date(Date.now() + index).toISOString(),
  };
}

for (const [kind, makeStore] of STORES) {
  test(`${kind}: owner code registers the first passkey once and opens a server-side session`, async () => {
    const { fetcher } = await harness(makeStore());
    try {
      const jar = new CookieJar();
      await bootstrap(fetcher, jar, await SoftAuthenticator.create());
      assert.equal((await get(fetcher, jar, "/settings/passkeys")).status, 200);
      const again = await postJson(fetcher, new CookieJar(), "/auth/passkey/register/options", { owner_code: OWNER_CODE });
      assert.equal(again.status, 409);
      assert.equal((await again.json() as { error: string }).error, "owner_already_registered");
    } finally {
      __setTestStore(null);
    }
  });

  test(`${kind}: adding a passkey needs manage step-up and reuses the owner's user handle`, async () => {
    const store = makeStore();
    const { fetcher } = await harness(store);
    try {
      const jar = new CookieJar();
      const first = await SoftAuthenticator.create();
      await bootstrap(fetcher, jar, first);
      const blocked = await postJson(fetcher, jar, "/auth/passkey/manage/add/options", { label: "Phone" });
      assert.equal(blocked.status, 403);
      assert.equal((await blocked.json() as { error: string }).error, "step_up_required");

      await stepUp(fetcher, jar, first);
      const options = await postJson(fetcher, jar, "/auth/passkey/manage/add/options", { label: "Phone" });
      const body = await options.clone().json() as { options: { excludeCredentials: Array<{ id: string }>; user: { id: string } } };
      assert.deepEqual(body.options.excludeCredentials.map((item) => item.id), [first.id]);
      assert.equal(body.options.user.id, await store.owner.webauthnUserId("prin_owner"));

      const second = await SoftAuthenticator.create();
      const added = await ceremony(fetcher, jar, second, "/auth/passkey/manage/add", "register", { label: "Phone" });
      assert.equal(added.status, 200, await added.clone().text());
      const passkeys = await store.owner.listPasskeys("prin_owner");
      assert.deepEqual(passkeys.map((item) => item.label), ["", "Phone"]);
      assert.equal(new Set(passkeys.map((item) => item.webauthn_user_id)).size, 1);
      assert.ok(passkeys.every((item) => item.rp_id === "ownmesh.example"));

      // The second passkey signs in on its own.
      const signedIn = await ceremony(fetcher, new CookieJar(), second, "/auth/passkey", "authenticate", { return_to: "/settings/passkeys" });
      assert.equal(signedIn.status, 200);
    } finally {
      __setTestStore(null);
    }
  });

  test(`${kind}: authentication challenge eviction preserves the other challenge kinds`, async () => {
    const { owner } = makeStore();
    const protectedKinds = ["register", "add_passkey", "step_up_manage", "recover_register"] as const;
    const challenge = (kind: OwnerAuthChallenge["kind"], id: string): OwnerAuthChallenge => ({
      kind, id, challenge: "challenge-value-with-length", return_to: "/approve",
      expires_at: Date.now() + 60_000, created_at: new Date().toISOString(),
    });
    for (const protectedKind of protectedKinds) {
      assert.equal(await owner.putChallenge(challenge(protectedKind, `protected_${protectedKind}`)), true);
    }
    for (let index = 0; index <= MAX_OWNER_CHALLENGES; index += 1) {
      assert.equal(await owner.putChallenge(challenge("authenticate", `authenticate_${index}`)), true);
    }
    assert.equal(await owner.takeChallenge("authenticate_0", "authenticate"), null);
    assert.ok(await owner.takeChallenge("authenticate_1", "authenticate"));
    for (const protectedKind of protectedKinds) {
      assert.ok(await owner.takeChallenge(`protected_${protectedKind}`, protectedKind));
      assert.equal(await owner.putChallenge(challenge(protectedKind, `new_${protectedKind}`)), true);
    }
  });

  test(`${kind}: recovery replaces the least-recently-used passkey at the ${MAX_OWNER_PASSKEYS}-passkey cap`, async () => {
    const store = makeStore();
    const { fetcher } = await harness(store);
    try {
      const jar = new CookieJar();
      const first = await SoftAuthenticator.create();
      await bootstrap(fetcher, jar, first);
      await stepUp(fetcher, jar, first);
      const generated = await postJson(fetcher, jar, "/auth/passkey/recovery/generate", {});
      const { codes } = await generated.json() as { codes: string[] };
      const registered: string[] = [first.id];
      for (let index = 2; index <= MAX_OWNER_PASSKEYS; index += 1) {
        const key = await SoftAuthenticator.create();
        const added = await ceremony(fetcher, jar, key, "/auth/passkey/manage/add", "register", { label: `Key ${index}` });
        assert.equal(added.status, 200, await added.clone().text());
        registered.push(key.id);
      }
      const full = await postJson(fetcher, jar, "/auth/passkey/manage/add/options", {});
      assert.equal(full.status, 409);
      assert.equal((await full.json() as { error: string }).error, "passkey_limit");

      // Refresh the first key's last use so the least-recently-used key is the first added key.
      await stepUp(fetcher, jar, first);
      const recoveredJar = new CookieJar();
      const replacement = await SoftAuthenticator.create();
      const recovered = await ceremony(fetcher, recoveredJar, replacement, "/auth/passkey/recover", "register", {
        recovery_code: codes[0]!,
        label: "Replacement",
      });
      assert.equal(recovered.status, 200, await recovered.clone().text());
      const surviving = (await store.owner.listPasskeys("prin_owner")).map((item) => item.credential_id);
      assert.equal(surviving.length, MAX_OWNER_PASSKEYS);
      assert.ok(surviving.includes(replacement.id));
      assert.ok(surviving.includes(first.id));
      assert.ok(!surviving.includes(registered[1]!));
      assert.equal((await get(fetcher, recoveredJar, "/settings/passkeys")).status, 200);
      assert.equal((await get(fetcher, jar, "/settings/passkeys")).status, 302);
    } finally {
      __setTestStore(null);
    }
  });

  test(`${kind}: removing a passkey ends only its sessions and never the last one`, async () => {
    const store = makeStore();
    const { fetcher } = await harness(store);
    try {
      const jarA = new CookieJar();
      const first = await SoftAuthenticator.create();
      await bootstrap(fetcher, jarA, first);
      await stepUp(fetcher, jarA, first);
      const last = await postJson(fetcher, jarA, "/auth/passkey/manage/delete", { credential_id: first.id });
      assert.equal(last.status, 409);
      assert.equal((await last.json() as { error: string }).error, "last_passkey");

      const second = await SoftAuthenticator.create();
      assert.equal((await ceremony(fetcher, jarA, second, "/auth/passkey/manage/add", "register", { label: "Spare" })).status, 200);
      const jarB = new CookieJar();
      assert.equal((await ceremony(fetcher, jarB, second, "/auth/passkey", "authenticate", { return_to: "/settings/passkeys" })).status, 200);
      assert.equal((await get(fetcher, jarB.clone(), "/settings/passkeys")).status, 200);

      const removed = await postJson(fetcher, jarA, "/auth/passkey/manage/delete", { credential_id: second.id });
      assert.equal(removed.status, 200);
      assert.equal((await get(fetcher, jarB, "/settings/passkeys")).status, 302, "the removed passkey's session ended");
      assert.equal((await get(fetcher, jarA, "/settings/passkeys")).status, 200, "other sessions stay");
    } finally {
      __setTestStore(null);
    }
  });

  test(`${kind}: logout and revoke-all end sessions and their approval presence on the server`, async () => {
    const store = makeStore();
    const { fetcher } = await harness(store);
    try {
      const authenticator = await SoftAuthenticator.create();
      const jar = new CookieJar();
      await bootstrap(fetcher, jar, authenticator);
      const stolen = jar.clone();
      const out = jar.absorb(await fetcher(new Request(`${ISSUER}/logout`, { method: "POST", headers: { origin: ISSUER, cookie: jar.header() } })));
      assert.equal(out.status, 303);
      assert.equal((await get(fetcher, stolen, "/settings/passkeys")).status, 302, "a copied cookie dies with logout");

      const other = new CookieJar();
      const fresh = await ceremony(fetcher, other, authenticator, "/auth/passkey", "authenticate", {
        return_to: "/approve?operation_id=op_alpha_123",
      });
      assert.equal(fresh.status, 200);
      assert.ok(other.get("__Host-ownmesh_presence"), "approval sign-in mints presence");
      const copy = other.clone();
      const revoke = await fetcher(new Request(`${ISSUER}/auth/sessions/revoke-all`, { method: "POST", headers: { origin: ISSUER, cookie: other.header() } }));
      assert.equal(revoke.status, 303);
      const post = await fetcher(new Request(`${ISSUER}/approve?operation_id=op_alpha_123`, {
        method: "POST",
        headers: { origin: ISSUER, cookie: copy.header(), "content-type": "application/x-www-form-urlencoded" },
        body: "decision=approve&transaction_id=apr_x&csrf_token=csrf_x",
      }));
      assert.equal(post.status, 401, "presence from a revoked session is rejected");
    } finally {
      __setTestStore(null);
    }
  });

  test(`${kind}: recovery codes need step-up, work once, and end every other session`, async () => {
    const store = makeStore();
    const { fetcher } = await harness(store);
    try {
      const jar = new CookieJar();
      const first = await SoftAuthenticator.create();
      await bootstrap(fetcher, jar, first);
      assert.equal((await postJson(fetcher, jar, "/auth/passkey/recovery/generate", {})).status, 403);
      await stepUp(fetcher, jar, first);
      const generated = await postJson(fetcher, jar, "/auth/passkey/recovery/generate", {});
      assert.equal(generated.headers.get("cache-control"), "no-store, no-cache");
      const { codes } = await generated.json() as { codes: string[] };
      assert.equal(codes.length, 10);
      assert.ok(codes.every((code) => /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/.test(code)));
      assert.equal(await store.owner.countRecoveryCodes("prin_owner"), 10);

      const recoveredJar = new CookieJar();
      const replacement = await SoftAuthenticator.create();
      const recovered = await ceremony(fetcher, recoveredJar, replacement, "/auth/passkey/recover", "register", {
        recovery_code: codes[0]!.toLowerCase(),
        label: "Recovered",
      });
      assert.equal(recovered.status, 200, await recovered.clone().text());
      assert.equal((await get(fetcher, recoveredJar, "/settings/passkeys")).status, 200);
      assert.equal((await get(fetcher, jar, "/settings/passkeys")).status, 302, "recovery ends older sessions");
      assert.equal(await store.owner.countRecoveryCodes("prin_owner"), 9);

      const reused = await ceremony(fetcher, new CookieJar(), await SoftAuthenticator.create(), "/auth/passkey/recover", "register", {
        recovery_code: codes[0],
      });
      assert.equal(reused.status, 401);
      assert.equal((await reused.json() as { error: string }).error, "recovery_code_invalid");
    } finally {
      __setTestStore(null);
    }
  });

  test(`${kind}: rename accepts 1 to 64 visible characters only`, async () => {
    const store = makeStore();
    const { fetcher } = await harness(store);
    try {
      const jar = new CookieJar();
      const first = await SoftAuthenticator.create();
      await bootstrap(fetcher, jar, first);
      await stepUp(fetcher, jar, first);
      for (const label of ["", "a".repeat(65), "evil‮txt.exe", "tag\u{E0041}", "line\nbreak"]) {
        const rejected = await postJson(fetcher, jar, "/auth/passkey/manage/rename", { credential_id: first.id, label });
        assert.equal(rejected.status, 400, JSON.stringify(label));
      }
      assert.equal((await postJson(fetcher, jar, "/auth/passkey/manage/rename", { credential_id: first.id, label: " Laptop " })).status, 200);
      assert.equal((await store.owner.getPasskey(first.id))?.label, "Laptop");
    } finally {
      __setTestStore(null);
    }
  });
}

test("sqlite: concurrent deletes always leave the last passkey for the current RP ID", async () => {
  const { store } = sqliteStore();
  await store.ensureBootstrap();
  await store.ensurePrincipal("prin_owner", "Owner", "human", "ten_default");
  const handle = "d2ViYXV0aG5fb3duZXJfaWQ";
  assert.equal(await store.owner.putInitialPasskey(passkey(1, handle)), true);
  assert.equal(await store.owner.addPasskey(passkey(2, handle)), true);
  assert.equal(await store.owner.addPasskey(passkey(3, handle, "old.example")), true);
  const results = await Promise.all([
    store.owner.deletePasskey("prin_owner", passkey(1, handle).credential_id, "ownmesh.example"),
    store.owner.deletePasskey("prin_owner", passkey(2, handle).credential_id, "ownmesh.example"),
  ]);
  assert.equal(results.filter(Boolean).length, 1);
  const left = await store.owner.listPasskeys("prin_owner");
  assert.equal(left.filter((item) => item.rp_id === "ownmesh.example").length, 1);
  // A passkey for another RP ID never counts toward the current one's last-key guard.
  assert.equal(await store.owner.deletePasskey("prin_owner", passkey(3, handle).credential_id, "ownmesh.example"), true);
});

test("a domain move offers no stale passkeys and points the owner to recovery", async () => {
  const store = new MemoryStore();
  const { fetcher } = await harness(store);
  try {
    await store.ensurePrincipal("prin_owner", "Owner", "human", "ten_default");
    assert.equal(await store.owner.putInitialPasskey(passkey(1, "d2ViYXV0aG5fb3duZXJfaWQ", "old.example")), true);
    const login = await (await fetcher(new Request(`${ISSUER}/login`))).text();
    assert.match(login, /No passkey is registered for ownmesh\.example/);
    assert.match(login, /href="\/recover"/);
    const options = await postJson(fetcher, new CookieJar(), "/auth/passkey/options", { return_to: "/" });
    assert.deepEqual((await options.json() as { options: { allowCredentials: unknown[] } }).options.allowCredentials, []);
    const bootstrap = await postJson(fetcher, new CookieJar(), "/auth/passkey/register/options", { owner_code: OWNER_CODE });
    assert.equal(bootstrap.status, 409, "a passkey for any RP ID keeps the owner code closed");
  } finally {
    __setTestStore(null);
  }
});

test("0024/0025 upgrade a populated database and close the legacy passkey path", async () => {
  const { store, db, migrate } = sqliteStore("0024");
  await store.ensureBootstrap();
  await store.ensurePrincipal("prin_owner", "Owner", "human", "ten_default");
  const now = new Date().toISOString();
  db.prepare(
    `INSERT INTO owner_passkeys (credential_id, principal_id, webauthn_user_id, public_key, counter, transports_json, device_type, backed_up, created_at)
     VALUES (?, 'prin_owner', ?, ?, 0, '[]', 'singleDevice', 0, ?)`,
  ).run("legacy_credential_0001", "d2ViYXV0aG5fb3duZXJfaWQ", new Uint8Array(64).fill(3), now);
  db.prepare(
    `INSERT INTO owner_auth_challenges (id, kind, challenge, return_to, expires_at, created_at)
     VALUES ('owner_registration', 'register', '0123456789abcdef0123456789abcdef', '/', ?, ?)`,
  ).run(new Date(Date.now() + 60_000).toISOString(), now);
  migrate();
  const legacy = await store.owner.getPasskey("legacy_credential_0001");
  assert.equal(legacy?.rp_id, "");
  assert.equal(legacy?.label, "");
  assert.equal(await store.owner.webauthnUserId("prin_owner"), null);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM owner_auth_challenges").get()?.n, 0, "in-flight challenges are dropped");
  assert.equal((await store.schemaReadiness()).schema_ready, true);

  const { fetcher } = await harness(store);
  try {
    const login = await (await fetcher(new Request(`${ISSUER}/login`))).text();
    assert.match(login, /No passkey is registered for ownmesh\.example/);
    assert.match(login, /reset-passkey/);
    const bootstrap = await postJson(fetcher, new CookieJar(), "/auth/passkey/register/options", { owner_code: OWNER_CODE });
    assert.equal(bootstrap.status, 409);
  } finally {
    __setTestStore(null);
  }
});

test("sqlite: two ceremonies racing one recovery code register exactly one passkey", async () => {
  const { store } = sqliteStore();
  const { fetcher } = await harness(store);
  try {
    const jar = new CookieJar();
    const first = await SoftAuthenticator.create();
    await bootstrap(fetcher, jar, first);
    await stepUp(fetcher, jar, first);
    const { codes } = await (await postJson(fetcher, jar, "/auth/passkey/recovery/generate", {})).json() as { codes: string[] };
    const racers = await Promise.all([0, 1].map(async () => {
      const racerJar = new CookieJar();
      const authenticator = await SoftAuthenticator.create();
      const options = await postJson(fetcher, racerJar, "/auth/passkey/recover/options", { recovery_code: codes[0] });
      assert.equal(options.status, 200, "both ceremonies start while the code is unused");
      const credential = await authenticator.register((await options.json() as { options: { challenge: string } }).options);
      return { racerJar, credential };
    }));
    const results = await Promise.all(racers.map(({ racerJar, credential }) => postJson(fetcher, racerJar, "/auth/passkey/recover/verify", credential)));
    assert.deepEqual(results.map((result) => result.status).sort(), [200, 409]);
    assert.equal((await store.owner.listPasskeys("prin_owner")).length, 2, "one recovered passkey, never two");
    assert.equal(await store.owner.countRecoveryCodes("prin_owner"), 9);
  } finally {
    __setTestStore(null);
  }
});
