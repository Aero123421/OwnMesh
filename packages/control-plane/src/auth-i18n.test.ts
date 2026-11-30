import assert from "node:assert/strict";
import test from "node:test";

import { AUTH_LOCALES, authLocale, authMessages, type AuthLocale } from "./auth-i18n.ts";

/** Flatten a catalog into `path -> rendered string`, calling message functions with sample args. */
function leaves(value: unknown, path = ""): Array<[string, string]> {
  if (typeof value === "string") return [[path, value]];
  if (typeof value === "function") {
    const rendered = (value as (...args: unknown[]) => unknown)("sample", 7);
    assert.equal(typeof rendered, "string", `${path} must render a string`);
    return [[path, rendered as string]];
  }
  assert.ok(value && typeof value === "object", `${path} must be a string, function or object`);
  return Object.entries(value).flatMap(([key, child]) => leaves(child, path ? `${path}.${key}` : key));
}

test("every locale defines the same keys with non-empty text", () => {
  const english = leaves(authMessages("en-US"));
  assert.ok(english.length > 100, "catalog is unexpectedly small");
  for (const locale of AUTH_LOCALES) {
    const rows = leaves(authMessages(locale));
    assert.deepEqual(rows.map(([key]) => key), english.map(([key]) => key), `${locale} keys`);
    for (const [key, text] of rows) {
      assert.ok(text.trim().length > 0, `${locale} ${key} is empty`);
      assert.ok(!/[\u0000-\u0008\u000B-\u001F‪-‮⁦-⁩​-‏﻿]/.test(text), `${locale} ${key} hides characters`);
    }
  }
});

test("non-English locales are translated, not copied", () => {
  const english = new Map(leaves(authMessages("en-US")));
  const proper = new Set(["scopes.offline_access", "consent.provenance.cimd", "consent.scopesHeading"]);
  for (const locale of AUTH_LOCALES.filter((l) => l !== "en-US")) {
    for (const [key, text] of leaves(authMessages(locale))) {
      if (proper.has(key)) continue;
      assert.notEqual(text, english.get(key), `${locale} ${key} is still English`);
    }
  }
});

test("existing English and Japanese copy keeps its contract", () => {
  const en = authMessages("en-US");
  assert.equal(en.login.signIn, "Sign in with passkey");
  assert.equal(en.login.create, "Create owner passkey");
  assert.equal(en.consent.title("ChatGPT"), "Authorize ChatGPT — OwnMesh");
  assert.equal(en.approve.listHeading, "Review pending operations");
  assert.equal(en.approve.denyAll, "Deny all pending");
  assert.equal(en.approve.batchHeading, "Review the exact selected set");
  assert.match(en.login.help, /ownmesh login --device/);
  assert.match(en.login.help, /reset-passkey/);
  const ja = authMessages("ja-JP");
  assert.equal(ja.login.signIn, "パスキーでサインイン");
  assert.equal(ja.device.deniedHeading, "デバイスを拒否しました");
  assert.match(ja.login.help, /ownmesh login --device/);
  assert.match(ja.login.help, /reset-passkey/);
});

test("authLocale resolves ui_locales, lang, then Accept-Language without reflecting input", () => {
  const cases: Array<[string, Record<string, string>, AuthLocale]> = [
    ["https://cp.test/login", { "accept-language": "ja-JP,ja;q=0.9" }, "ja-JP"],
    ["https://cp.test/login?ui_locales=ru", {}, "ru-RU"],
    ["https://cp.test/login?lang=zh-CN", {}, "zh-Hans"],
    ["https://cp.test/login?lang=%3Cscript%3E", {}, "en-US"],
    ["https://cp.test/login?ui_locales=fr%20ja", {}, "ja-JP"],
    ["https://cp.test/login?ui_locales=ru&lang=ja", { "accept-language": "zh" }, "ru-RU"],
    ["https://cp.test/login", { "accept-language": "de, zh-TW;q=0.8" }, "zh-Hans"],
    ["https://cp.test/login", {}, "en-US"],
  ];
  for (const [url, headers, expected] of cases) {
    assert.equal(authLocale(new Request(url, { headers })), expected, url);
  }
});
