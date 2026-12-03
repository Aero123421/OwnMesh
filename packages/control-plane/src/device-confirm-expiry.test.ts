import assert from "node:assert/strict";
import test from "node:test";
import { sqliteStore } from "./__tests__/owner-harness.ts";
import { authMessages } from "./auth-i18n.ts";
import { handleDeviceVerification } from "./oauth.ts";
import { MemoryStore, type ControlPlaneStore } from "./store.ts";

const ISSUER = "https://cp.test";
const PRINCIPAL = { id: "prin_dev", tenant_id: "ten_default" };
const BROWSER = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

type Fixture = {
  name: string;
  store: ControlPlaneStore;
  /** Move one expiry into the past without waiting on the wall clock. */
  expireForm(transactionId: string): void;
  expireCode(userCode: string): void;
};

function memoryFixture(): Fixture {
  const store = new MemoryStore();
  return {
    name: "memory",
    store,
    expireForm: (id) => {
      store.verificationTransactions.get(id)!.expires_at = Date.now() - 1_000;
    },
    expireCode: (userCode) => {
      for (const dc of store.deviceCodes.values()) if (dc.user_code === userCode) dc.expires_at = Date.now() - 1_000;
    },
  };
}

function sqlFixture(): Fixture {
  const { store, db } = sqliteStore();
  const past = () => new Date(Date.now() - 1_000).toISOString();
  return {
    name: "sqlite",
    store,
    expireForm: (id) => {
      db.prepare("UPDATE device_verification_transactions SET expires_at = ? WHERE id = ?").run(past(), id);
    },
    expireCode: (userCode) => {
      db.prepare("UPDATE device_codes SET expires_at = ? WHERE user_code = ?").run(past(), userCode);
    },
  };
}

async function seedCode(store: ControlPlaneStore, userCode: string, codeTtlMs = 15 * 60_000) {
  await store.ensureBootstrap();
  await store.putClient({ client_id: "cli", tenant_id: "ten_default", client_name: "ownmesh-cli", redirect_uris: [], created_at: new Date().toISOString() });
  await store.putDeviceCode({
    device_code: `dcode_${userCode}`, user_code: userCode, client_id: "cli", scope: "ownmesh.read",
    verification_uri: `${ISSUER}/oauth/device`, interval_sec: 5, expires_at: Date.now() + codeTtlMs, status: "pending",
  });
}

async function openConfirmation(store: ControlPlaneStore, userCode: string, locale = "en-US") {
  const page = await handleDeviceVerification(new Request(`${ISSUER}/oauth/device?user_code=${userCode}`, {
    headers: { accept: BROWSER, "accept-language": locale },
  }), store, { principal: PRINCIPAL });
  assert.equal(page.status, 200);
  const markup = await page.text();
  const transactionId = /name="transaction_id" value="([^"]+)"/.exec(markup)?.[1];
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(markup)?.[1];
  assert.ok(transactionId && csrf);
  return { markup, transactionId, csrf };
}

function decide(
  store: ControlPlaneStore,
  form: { transactionId: string; csrf: string },
  opts: { accept?: string; locale?: string; decision?: string } = {},
) {
  const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded" };
  if (opts.accept) headers.accept = opts.accept;
  if (opts.locale) headers["accept-language"] = opts.locale;
  return handleDeviceVerification(new Request(`${ISSUER}/oauth/device`, {
    method: "POST",
    headers,
    body: new URLSearchParams({ transaction_id: form.transactionId, csrf_token: form.csrf, decision: opts.decision ?? "approve" }),
  }), store, { principal: PRINCIPAL });
}

for (const makeFixture of [memoryFixture, sqlFixture]) {
  const label = makeFixture().name;

  test(`${label}: the confirmation page shows its own expiry next to the code expiry`, async () => {
    const { store } = makeFixture();
    await seedCode(store, "BCDF-GHJK");
    const before = Date.now();
    const { markup } = await openConfirmation(store, "BCDF-GHJK");
    const t = authMessages("en-US").device;
    const shown = (labelText: string) => {
      const value = new RegExp(`<dt>${labelText}</dt><dd>([^<]+)</dd>`).exec(markup)?.[1];
      assert.ok(value, `${labelText} row`);
      return Date.parse(value);
    };
    const formExpires = shown(t.formExpires);
    const codeExpires = shown(t.expires);
    assert.ok(formExpires < codeExpires, "a 15 minute code outlives the 5 minute form");
    assert.ok(formExpires >= before + 5 * 60_000 - 1_000 && formExpires <= Date.now() + 5 * 60_000);
  });

  test(`${label}: an expired form with a live code explains the restart and links to code entry`, async () => {
    const fixture = makeFixture();
    await seedCode(fixture.store, "LMNP-QRST");
    const form = await openConfirmation(fixture.store, "LMNP-QRST", "ja-JP");
    fixture.expireForm(form.transactionId);

    const response = await decide(fixture.store, form, { accept: BROWSER, locale: "ja-JP" });
    assert.equal(response.status, 400, "the failure status is unchanged");
    assert.match(response.headers.get("content-type") || "", /^text\/html/);
    const markup = await response.text();
    const t = authMessages("ja-JP").device;
    assert.match(markup, /<html lang="ja-JP">/);
    assert.ok(markup.includes(t.formExpiredHeading));
    assert.ok(markup.includes(`<a href="/oauth/device">${t.enterCodeLink}</a>`));
    assert.ok(!markup.includes("LMNP-QRST"), "the code is never embedded in the recovery link or page");
    assert.ok(!markup.includes('name="transaction_id"'), "no decision is re-offered automatically");
    assert.equal((await fixture.store.getDeviceCodeByUserCode("LMNP-QRST"))?.status, "pending");

    const again = await openConfirmation(fixture.store, "LMNP-QRST", "ja-JP");
    assert.notEqual(again.transactionId, form.transactionId, "re-entering the code mints a fresh confirmation");
    assert.equal((await decide(fixture.store, again, { accept: BROWSER })).status, 200);
  });

  test(`${label}: a form whose code also expired asks for a new code from the terminal`, async () => {
    const fixture = makeFixture();
    await seedCode(fixture.store, "VWXZ-BCDF");
    const form = await openConfirmation(fixture.store, "VWXZ-BCDF");
    fixture.expireForm(form.transactionId);
    fixture.expireCode("VWXZ-BCDF");
    const response = await decide(fixture.store, form, { accept: BROWSER });
    assert.equal(response.status, 400);
    const markup = await response.text();
    const t = authMessages("en-US").device;
    assert.ok(markup.includes(t.codeExpiredHeading));
    assert.ok(!markup.includes(t.formExpiredHeading));
    assert.ok(markup.includes('<a href="/oauth/device">'));
  });

  test(`${label}: replaying a decided form says it was already decided; JSON clients keep the JSON error`, async () => {
    const fixture = makeFixture();
    await seedCode(fixture.store, "GHJK-LMNP");
    const form = await openConfirmation(fixture.store, "GHJK-LMNP");
    assert.equal((await decide(fixture.store, form, { accept: BROWSER })).status, 200);

    const replay = await decide(fixture.store, form, { accept: BROWSER });
    assert.equal(replay.status, 400);
    assert.ok((await replay.text()).includes(authMessages("en-US").device.decidedHeading));
    assert.equal((await fixture.store.getDeviceCodeByUserCode("GHJK-LMNP"))?.status, "approved");

    for (const accept of [undefined, "application/json", "*/*"]) {
      const api = await decide(fixture.store, form, { accept });
      assert.equal(api.status, 400);
      assert.deepEqual(await api.json(), { error: "invalid_request", error_description: "invalid, expired, or used transaction" });
    }
  });

  test(`${label}: a wrong CSRF token reveals nothing about the transaction`, async () => {
    const fixture = makeFixture();
    await seedCode(fixture.store, "QRST-VWXZ");
    const form = await openConfirmation(fixture.store, "QRST-VWXZ");
    fixture.expireForm(form.transactionId);
    const forged = await decide(fixture.store, { ...form, csrf: "csrf_forged" }, { accept: BROWSER });
    assert.equal(forged.status, 400);
    const markup = await forged.text();
    const t = authMessages("en-US").device;
    assert.ok(markup.includes(t.unusableHeading));
    for (const specific of [t.formExpiredHeading, t.codeExpiredHeading, t.decidedHeading]) {
      assert.ok(!markup.includes(specific));
    }
    assert.equal(await fixture.store.getDeviceVerificationTransaction(form.transactionId, "0".repeat(64), PRINCIPAL.id), null);
    assert.equal((await fixture.store.getDeviceCodeByUserCode("QRST-VWXZ"))?.status, "pending");
  });

  test(`${label}: an expired form stays a JSON error for API clients`, async () => {
    const fixture = makeFixture();
    await seedCode(fixture.store, "BCDF-QRST");
    const form = await openConfirmation(fixture.store, "BCDF-QRST");
    fixture.expireForm(form.transactionId);
    const api = await decide(fixture.store, form, { accept: "application/json" });
    assert.equal(api.status, 400);
    assert.equal((await api.json() as { error: string }).error, "invalid_request");
  });
}
