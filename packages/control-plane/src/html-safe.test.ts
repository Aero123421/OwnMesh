import assert from "node:assert/strict";
import test from "node:test";

import {
  SafeHtml,
  escapeHtml,
  html,
  jsonScriptBlock,
  revealInvisible,
  sanitizeDisplayText,
} from "./html-safe.ts";

test("escapeHtml escapes the five HTML-significant characters", () => {
  assert.equal(escapeHtml(`<a href="x" title='y'>&</a>`), "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;");
  assert.equal(escapeHtml("plain text"), "plain text");
});

test("html tag escapes strings, keeps nested SafeHtml, and flattens arrays", () => {
  const inner = html`<b>${"<i>"}</b>`;
  assert.equal(String(inner), "<b>&lt;i&gt;</b>");
  const out = html`<ul>${["a", "<b>"].map((v) => html`<li>${v}</li>`)}</ul>${inner}`;
  assert.equal(String(out), "<ul><li>a</li><li>&lt;b&gt;</li></ul><b>&lt;i&gt;</b>");
});

test("html tag renders null, undefined and false as nothing and numbers as text", () => {
  const show = false as boolean;
  assert.equal(String(html`<p>${null}${undefined}${show && html`<b>x</b>`}${42}${0}</p>`), "<p>420</p>");
});

test("html tag escapes attribute breakouts", () => {
  const evil = `"><script>alert(1)</script>`;
  const out = String(html`<input value="${evil}">`);
  assert.equal(out, `<input value="&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;">`);
  assert.ok(!out.includes("<script>"));
});

test("html tag rejects values outside HtmlValue at runtime", () => {
  assert.throws(() => html`${{} as never}`, TypeError);
  assert.throws(() => html`${true as never}`, TypeError);
  assert.throws(() => html`${(() => 1) as never}`, TypeError);
});

test("SafeHtml cannot be constructed or forged outside the module", () => {
  const construct = SafeHtml as unknown as new (token: symbol, markup: string) => SafeHtml;
  assert.throws(() => new construct(Symbol("x"), "<script>"), TypeError);
  const forged = Object.create(SafeHtml.prototype) as SafeHtml;
  assert.throws(() => forged.toString(), TypeError);
  assert.equal(String(html`${"<b>"}`), "&lt;b&gt;");
});

test("sanitizeDisplayText strips every disguise character and keeps tab and newline", () => {
  const removed = [
    "\u0000", "\u0008", "\u000B", "\r", "\u001B", "\u007F", "\u0080", "\u009F",
    "‪", "‫", "‬", "‭", "‮",
    "⁦", "⁧", "⁨", "⁩",
    "‎", "‏", "؜",
    "​", "‌", "‍", "⁠", "⁤", "﻿", "᠎",
    "￹", "￺", "￻",
    "\u{E0000}", "\u{E0041}", "\u{E007F}",
  ];
  for (const ch of removed) {
    assert.equal(sanitizeDisplayText(`a${ch}b`), "ab", `U+${ch.codePointAt(0)!.toString(16)} must be removed`);
  }
  assert.equal(sanitizeDisplayText("a\tb\nc"), "a\tb\nc");
  assert.equal(sanitizeDisplayText("日本語 текст 中文 ✓"), "日本語 текст 中文 ✓");
  assert.equal(sanitizeDisplayText("\u{1F600}"), "\u{1F600}");
});

test("html tag sanitizes interpolated strings but not literal template parts", () => {
  assert.equal(String(html`<p>${"ab‮cd​ef\u{E0041}"}</p>`), "<p>abcdef</p>");
});

test("revealInvisible shows the removed characters as visible tokens", () => {
  assert.equal(revealInvisible("a‮b"), "a\\u{202E}b");
  assert.equal(revealInvisible("x\u{E0041}y"), "x\\u{E0041}y");
  assert.equal(revealInvisible("a\u0000b​c"), "a\\u{0000}b\\u{200B}c");
  assert.equal(revealInvisible("keep\ttab\nand ünïcode"), "keep\ttab\nand ünïcode");
});

test("jsonScriptBlock writes an inert JSON data block that cannot close the element", () => {
  const out = String(jsonScriptBlock("auth-data", { v: "</script><b>&\u2028\u2029", n: 1 }));
  assert.match(out, /^<script type="application\/json" id="auth-data">/);
  assert.ok(out.endsWith("</script>"));
  const body = out.slice(out.indexOf(">") + 1, -"</script>".length);
  assert.ok(!/[<>&\u2028\u2029]/.test(body), "payload must not contain raw <, >, & or line separators");
  assert.deepEqual(JSON.parse(body), { v: "</script><b>&\u2028\u2029", n: 1 });
});

test("jsonScriptBlock validates the id and the payload", () => {
  for (const id of ["", "Auth", "1a", "a b", "a\"b", "a".repeat(65), "a_b"]) {
    assert.throws(() => jsonScriptBlock(id, {}), TypeError, id);
  }
  assert.throws(() => jsonScriptBlock("ok", undefined), TypeError);
  assert.doesNotThrow(() => jsonScriptBlock("a".repeat(64), {}));
});
