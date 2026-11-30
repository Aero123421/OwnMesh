/**
 * Type-safe HTML templating for every browser page the control plane serves.
 *
 * Markup is a `SafeHtml` value minted only by the `html` tag or
 * `jsonScriptBlock`. Interpolated strings are always sanitized and escaped, so
 * a caller cannot concatenate untrusted text into markup by accident: a plain
 * `string` is never accepted where `SafeHtml` is required.
 */

const MINT: unique symbol = Symbol("SafeHtml.mint");

export class SafeHtml {
  readonly #html: string;

  private constructor(token: symbol, markup: string) {
    if (token !== MINT) throw new TypeError("SafeHtml can only be created by the html tag");
    this.#html = markup;
  }

  toString(): string {
    return this.#html;
  }

  static [MINT](markup: string): SafeHtml {
    return new SafeHtml(MINT, markup);
  }
}

export type HtmlValue =
  | SafeHtml
  | string
  | number
  | null
  | undefined
  | false
  | readonly HtmlValue[];

/**
 * Characters that hide or reorder text for the human reading it:
 * C0 controls (except tab and newline), DEL, C1, BiDi embeddings, overrides,
 * isolates and marks, zero-width and invisible operators, interlinear
 * annotation, and the TAG block used for ASCII smuggling.
 */
const INVISIBLE =
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F؜᠎​-‏‪-‮⁠-⁤⁦-⁩﻿￹-￻\u{E0000}-\u{E007F}]/gu;

/** The single HTML text/attribute escaper in the repository. */
export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Remove characters that can disguise what a human is reading. */
export function sanitizeDisplayText(value: string): string {
  return value.replace(INVISIBLE, "");
}

/** Show the characters `sanitizeDisplayText` removes as visible `\u{XXXX}` tokens. */
export function revealInvisible(value: string): string {
  return value.replace(
    INVISIBLE,
    (ch) => `\\u{${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}}`,
  );
}

function render(value: HtmlValue): string {
  if (value instanceof SafeHtml) return value.toString();
  if (typeof value === "string") return escapeHtml(sanitizeDisplayText(value));
  if (typeof value === "number") return String(value);
  if (value === null || value === undefined || value === false) return "";
  if (Array.isArray(value)) return value.map(render).join("");
  throw new TypeError("unsupported html template value");
}

/**
 * Tagged template. Literal parts are trusted markup written in source;
 * interpolations are escaped unless they are already `SafeHtml`.
 */
export function html(strings: TemplateStringsArray, ...values: HtmlValue[]): SafeHtml {
  let out = strings[0]!;
  for (let i = 0; i < values.length; i++) {
    out += render(values[i]!) + strings[i + 1]!;
  }
  return SafeHtml[MINT](out);
}

const JSON_BLOCK_ID = /^[a-z][a-z0-9-]{0,63}$/;
const JSON_ESCAPES: Record<string, string> = {
  "<": "\\u003c",
  ">": "\\u003e",
  "&": "\\u0026",
  "\u2028": "\\u2028",
  "\u2029": "\\u2029",
};

/**
 * Non-executable `<script type="application/json">` data block, the only way
 * the server hands structured data (localized strings, redirects) to the
 * shipped client script. `<`, `>`, `&` and the JS line separators are written as
 * unicode escapes so the payload can never close the element.
 */
export function jsonScriptBlock(id: string, data: unknown): SafeHtml {
  if (!JSON_BLOCK_ID.test(id)) throw new TypeError("invalid json script block id");
  const json = JSON.stringify(data);
  if (json === undefined) throw new TypeError("json script block data is not serializable");
  const body = json.replace(/[<>&\u2028\u2029]/g, (ch) => JSON_ESCAPES[ch]!);
  return SafeHtml[MINT](`<script type="application/json" id="${id}">${body}</script>`);
}
