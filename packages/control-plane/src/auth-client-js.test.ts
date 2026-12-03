import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";
import { AUTH_CLIENT_JS } from "./auth-client-js.ts";
import { authMessages } from "./auth-i18n.ts";
import { recoverPage } from "./owner-recovery.ts";

const ISSUER = "https://cp.example.test";

type FakeInput = { name: string; value: string };
type FakeButton = { disabled: boolean };
type Submit = (event: { preventDefault(): void; submitter?: unknown }) => Promise<void>;

/**
 * Runs the shipped page script against the real /recover markup and a minimal
 * DOM. Only the network replies are synthetic; no passkey ceremony is real.
 */
function recoverHarness(locale: string, replies: Array<() => Response>) {
  const page = recoverPage(new Request(`${ISSUER}/recover`, { headers: { "accept-language": locale } }), ISSUER);
  return page.text().then((markup) => {
    const authData = markup.match(/<script type="application\/json" id="auth-data">([\s\S]*?)<\/script>/)?.[1];
    assert.ok(authData, "recover page must embed #auth-data");
    const formTag = markup.match(/<form[^>]*data-passkey-form[^>]*>/)?.[0] ?? "";
    const attr = (name: string) => formTag.match(new RegExp(`${name}="([^"]*)"`))?.[1] ?? "";
    assert.equal(attr("data-endpoint"), "/auth/passkey/recover");

    const inputs: Record<string, FakeInput> = {};
    for (const name of attr("data-fields").split(" ")) inputs[name] = { name, value: "" };
    const button: FakeButton = { disabled: false };
    const listeners: Submit[] = [];
    const form = {
      dataset: { mode: attr("data-mode"), endpoint: attr("data-endpoint"), fields: attr("data-fields"), after: attr("data-after") },
      elements: inputs,
      querySelectorAll: (selector: string) => (selector === "button" ? [button] : []),
      addEventListener: (type: string, listener: Submit) => {
        if (type === "submit") listeners.push(listener);
      },
    };
    const status = { textContent: "" };
    const requests: string[] = [];
    const ceremonies: string[] = [];
    const document = {
      getElementById: (id: string) => (id === "auth-data" ? { textContent: authData } : null),
      querySelector: (selector: string) => (selector === "[data-status]" ? status : null),
      querySelectorAll: (selector: string) => (selector === "form[data-passkey-form]" ? [form] : []),
    };
    const navigator = {
      credentials: {
        create: async () => {
          ceremonies.push("create");
          throw Object.assign(new Error("dismissed"), { name: "NotAllowedError" });
        },
        get: async () => {
          ceremonies.push("get");
          return null;
        },
      },
    };
    const fetch = async (path: string) => {
      requests.push(path);
      const next = replies.shift();
      assert.ok(next, `unexpected request ${path}`);
      return next();
    };
    vm.runInNewContext(AUTH_CLIENT_JS, {
      document,
      navigator,
      window: { PublicKeyCredential: function PublicKeyCredential() {} },
      location: { origin: ISSUER, assign() {}, reload() {} },
      fetch,
      atob,
      btoa,
      URL,
    }, { filename: "passkey.js" });
    assert.equal(listeners.length, 1);
    const submit = async () => {
      await listeners[0]!({ preventDefault() {} });
    };
    return { inputs, button, status, requests, ceremonies, submit };
  });
}

const unavailable = (headers: Record<string, string> = {}, error = "storage_unavailable") => () =>
  new Response(JSON.stringify({ error, error_description: "control-plane storage is temporarily unavailable" }), {
    status: 503,
    headers: { "content-type": "application/json", ...headers },
  });

test("recover: a 503 before the passkey step says temporarily unavailable with the Retry-After wait", async () => {
  const ja = authMessages("ja-JP").js;
  const ui = await recoverHarness("ja-JP", [unavailable({ "retry-after": "60" })]);
  ui.inputs.recovery_code!.value = "ABCD-EFGH-IJKL";
  ui.inputs.label!.value = "ノートPC";
  await ui.submit();

  assert.deepEqual(ui.requests, ["/auth/passkey/recover/options"]);
  assert.deepEqual(ui.ceremonies, [], "no browser passkey prompt may start after a failed options step");
  assert.equal(ui.status.textContent, ja.unavailableRetry.replace("{seconds}", "60"));
  assert.notEqual(ui.status.textContent, ja.failed);
  assert.equal(ui.button.disabled, false, "the button must be usable again");
  assert.equal(ui.inputs.recovery_code!.value, "ABCD-EFGH-IJKL", "the recovery code is kept");
  assert.equal(ui.inputs.label!.value, "ノートPC");
});

test("recover: retrying after a 503 reaches the passkey step with the same input", async () => {
  const en = authMessages("en-US").js;
  const options = () => new Response(JSON.stringify({
    options: { challenge: "AAAA", rp: { id: "cp.example.test" }, user: { id: "AAAA", name: "owner" } },
  }), { status: 200, headers: { "content-type": "application/json" } });
  const ui = await recoverHarness("en-US", [unavailable({ "retry-after": "15" }), options]);
  ui.inputs.recovery_code!.value = "ABCD-EFGH-IJKL";
  await ui.submit();
  assert.equal(ui.status.textContent, en.unavailableRetry.replace("{seconds}", "15"));
  await ui.submit();
  assert.deepEqual(ui.requests, ["/auth/passkey/recover/options", "/auth/passkey/recover/options"]);
  assert.deepEqual(ui.ceremonies, ["create"]);
  assert.equal(ui.status.textContent, en.dismissed, "a cancelled prompt keeps its own message");
});

test("recover: a 503 without a usable Retry-After falls back to the generic wait", async () => {
  const en = authMessages("en-US").js;
  const unusable: Array<Record<string, string>> = [
    {},
    { "retry-after": "Wed, 21 Oct 2026 07:28:00 GMT" },
    { "retry-after": "0" },
    { "retry-after": "-5" },
  ];
  for (const headers of unusable) {
    const ui = await recoverHarness("en-US", [unavailable(headers)]);
    await ui.submit();
    assert.equal(ui.status.textContent, en.unavailable, JSON.stringify(headers));
  }
  const capped = await recoverHarness("en-US", [unavailable({ "retry-after": "999999" })]);
  await capped.submit();
  assert.equal(capped.status.textContent, en.unavailableRetry.replace("{seconds}", "3600"));
});

test("recover: invalid codes, rate limits, and configuration errors keep their specific messages", async () => {
  const en = authMessages("en-US").js;
  const reply = (status: number, error: string) => () =>
    new Response(JSON.stringify({ error }), { status, headers: { "content-type": "application/json", "retry-after": "60" } });
  const cases: Array<[() => Response, string]> = [
    [reply(401, "recovery_code_invalid"), en.errors.recovery_code_invalid],
    [reply(429, "rate_limited"), en.errors.rate_limited],
    [unavailable({ "retry-after": "60" }, "owner_auth_unavailable"), en.errors.owner_auth_unavailable],
    [reply(400, "verification_failed"), en.failed],
  ];
  for (const [response, expected] of cases) {
    const ui = await recoverHarness("en-US", [response]);
    ui.inputs.recovery_code!.value = "ABCD-EFGH-IJKL";
    await ui.submit();
    assert.equal(ui.status.textContent, expected);
    assert.equal(ui.inputs.recovery_code!.value, "ABCD-EFGH-IJKL");
    assert.equal(ui.button.disabled, false);
  }
});
