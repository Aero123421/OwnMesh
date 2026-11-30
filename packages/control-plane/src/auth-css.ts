/**
 * Stylesheet for every control-plane browser page, served as the hashed
 * built-in asset `/assets/auth.<hash>.css` (see auth-assets.ts).
 *
 * Contrast (WCAG 2.1 AA) is a property of the color tokens below and is checked
 * by auth-ui-security.test.ts: text >= 4.8:1, UI borders >= 3.5:1, focus ring >= 3:1.
 * Keep every color a `--token: #rrggbb;` declaration so that test can parse it.
 */
export const AUTH_CSS = `:root {
  color-scheme: light dark;
  --bg: #f5f6f8;
  --surface: #ffffff;
  --surface-2: #eceff3;
  --text: #14181f;
  --muted: #4b5563;
  --border: #6b7280;
  --accent: #2b44c7;
  --on-accent: #ffffff;
  --danger: #b42318;
  --on-danger: #ffffff;
  --ok: #166534;
  --focus: #1d4ed8;
  --risk-critical: #a3151a;
  --risk-high: #a13a00;
  --risk-medium: #7a5200;
  --risk-low: #166534;
  --font: system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", "Hiragino Sans", "Yu Gothic", "Microsoft YaHei", "Noto Sans CJK SC", sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}

@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1116;
    --surface: #161b22;
    --surface-2: #1f2630;
    --text: #e8ebf0;
    --muted: #a3acb9;
    --border: #7d8796;
    --accent: #8fa6ff;
    --on-accent: #0e1116;
    --danger: #ff8f85;
    --on-danger: #0e1116;
    --ok: #6fd49a;
    --focus: #a9bbff;
    --risk-critical: #ff8f85;
    --risk-high: #ffa466;
    --risk-medium: #f0b45a;
    --risk-low: #6fd49a;
  }
}

*, *::before, *::after { box-sizing: border-box; }
html { background: var(--bg); color: var(--text); font: 1rem/1.55 var(--font); -webkit-text-size-adjust: 100%; }
body { margin: 0; min-height: 100vh; display: flex; flex-direction: column; }
:focus-visible { outline: 0.1875rem solid var(--focus); outline-offset: 0.125rem; }

.skip { position: absolute; left: 0.5rem; top: -4rem; padding: 0.75rem 1rem; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-radius: 0.375rem; z-index: 10; }
.skip:focus { top: 0.5rem; }

.site-header, main, .site-footer { width: min(100% - 2rem, 42rem); margin-inline: auto; }
.site-header { display: flex; align-items: center; gap: 0.625rem; padding: 1.5rem 0 1rem; }
.brand { display: inline-flex; align-items: center; gap: 0.625rem; font-weight: 650; font-size: 1.125rem; letter-spacing: 0.01em; }
.mark { width: 1.75rem; height: 1.75rem; flex: none; color: var(--accent); fill: none; stroke: currentColor; stroke-width: 1.75; stroke-linecap: round; stroke-linejoin: round; }
main { flex: 1; padding-bottom: 1.5rem; }
.site-footer { padding: 1rem 0 2rem; color: var(--muted); font-size: 0.875rem; }
.site-footer p { margin: 0; overflow-wrap: anywhere; }

.card { background: var(--surface); border: 1px solid var(--border); border-radius: 0.75rem; padding: 1.5rem; }
.eyebrow { margin: 0 0 0.375rem; color: var(--muted); font-size: 0.8125rem; font-weight: 600; letter-spacing: 0.04em; text-transform: uppercase; }
h1 { margin: 0 0 0.5rem; font-size: 1.5rem; line-height: 1.25; overflow-wrap: anywhere; }
h2 { margin: 1.5rem 0 0.5rem; font-size: 1.0625rem; line-height: 1.3; }
.intro { margin: 0 0 1.25rem; color: var(--muted); }
p { margin: 0 0 1rem; }

.stack { display: grid; gap: 1rem; }
label { display: block; margin: 0 0 0.375rem; font-weight: 600; font-size: 0.9375rem; }
input:not([type="checkbox"]):not([type="radio"]) { width: 100%; min-height: 2.75rem; padding: 0.625rem 0.75rem; border: 1px solid var(--border); border-radius: 0.5rem; background: var(--surface); color: var(--text); font: inherit; }
input[type="checkbox"], input[type="radio"] { width: 1.25rem; height: 1.25rem; margin: 0.125rem 0 0; flex: none; accent-color: var(--accent); }

button { min-height: 2.75rem; padding: 0.625rem 1.125rem; border: 1px solid var(--border); border-radius: 0.5rem; background: var(--surface-2); color: var(--text); font: inherit; font-weight: 600; cursor: pointer; }
button.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }
button.danger { background: var(--surface); border-color: var(--danger); color: var(--danger); }
button.danger-solid { background: var(--danger); border-color: var(--danger); color: var(--on-danger); }
button.wide { width: 100%; }
button:disabled { cursor: not-allowed; opacity: 0.6; }
.actions { display: flex; flex-wrap: wrap; gap: 0.75rem; margin-top: 1rem; }
.actions button { flex: 1 1 10rem; }
.copy { min-height: 2.75rem; min-width: 2.75rem; padding: 0.375rem 0.75rem; font-size: 0.875rem; }

.status { min-height: 1.5rem; margin: 0.75rem 0 0; color: var(--muted); font-size: 0.9375rem; }
.alert { margin: 0 0 1rem; padding: 0.75rem 1rem; border: 1px solid var(--danger); border-left-width: 0.375rem; border-radius: 0.5rem; background: var(--surface); color: var(--danger); font-weight: 600; }
.note { margin: 1rem 0 0; padding: 0.75rem 1rem; border-left: 0.25rem solid var(--border); background: var(--surface-2); color: var(--muted); font-size: 0.9375rem; border-radius: 0.25rem; }
.help { margin-top: 1rem; padding-top: 0.75rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.9375rem; }
summary { cursor: pointer; min-height: 2.75rem; display: flex; align-items: center; font-weight: 600; color: var(--text); }

code, pre, .mono { font-family: var(--mono); font-size: 0.875rem; }
code { overflow-wrap: anywhere; }
pre { margin: 0.5rem 0 0; padding: 0.75rem 1rem; max-height: 18rem; overflow: auto; border: 1px solid var(--border); border-radius: 0.5rem; background: var(--surface-2); white-space: pre-wrap; overflow-wrap: anywhere; }
a { color: var(--accent); text-underline-offset: 0.2em; }

dl.meta { display: grid; grid-template-columns: minmax(7rem, 11rem) 1fr; gap: 0.5rem 1rem; margin: 0 0 1rem; padding: 0.75rem 1rem; border: 1px solid var(--border); border-radius: 0.5rem; background: var(--surface-2); }
dl.meta dt { color: var(--muted); font-size: 0.9375rem; }
dl.meta dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
dd.with-copy { display: flex; align-items: center; justify-content: space-between; gap: 0.75rem; }
.hash { font-family: var(--mono); font-size: 0.8125rem; word-break: break-all; }

.scope-list { list-style: none; margin: 0 0 1rem; padding: 0; display: grid; gap: 0.5rem; }
.scope-list li { padding: 0.625rem 0.875rem; border: 1px solid var(--border); border-radius: 0.5rem; }
.scope-list strong { display: block; font-family: var(--mono); font-size: 0.875rem; }
.scope-list span { color: var(--muted); font-size: 0.9375rem; }

.origin-card { margin: 0 0 1rem; padding: 1rem; border: 2px solid var(--accent); border-radius: 0.75rem; background: var(--surface-2); }
.origin-card .label { margin: 0 0 0.25rem; color: var(--muted); font-size: 0.8125rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; }
.origin { margin: 0 0 0.5rem; font-family: var(--mono); font-size: 1.25rem; font-weight: 650; overflow-wrap: anywhere; }
.origin-card .hint { margin: 0; color: var(--muted); font-size: 0.9375rem; }
.badge { display: inline-flex; align-items: center; gap: 0.375rem; margin: 0 0 0.5rem; padding: 0.125rem 0.625rem; border: 1px solid var(--ok); border-radius: 999px; color: var(--ok); font-size: 0.875rem; font-weight: 650; }

.zone { margin: 0 0 1rem; padding: 1rem; border-radius: 0.75rem; }
.zone-verified { border: 2px solid var(--ok); background: var(--surface); }
.zone-untrusted { border: 2px dashed var(--border); background: var(--surface-2); }
.zone-title { margin: 0 0 0.25rem; font-size: 1rem; font-weight: 700; }
.zone-hint { margin: 0 0 0.75rem; color: var(--muted); font-size: 0.875rem; }
.zone dl.meta { background: transparent; border: 0; padding: 0; margin: 0; }
.zone h3 { margin: 0.75rem 0 0.25rem; font-size: 0.9375rem; }
.untrusted-text { margin: 0 0 0.5rem; overflow-wrap: anywhere; white-space: pre-wrap; }

.risk { display: inline-flex; align-items: center; gap: 0.375rem; padding: 0.125rem 0.625rem; border: 2px solid currentColor; border-radius: 0.375rem; font-weight: 700; font-size: 0.9375rem; }
.risk-critical { color: var(--risk-critical); }
.risk-high { color: var(--risk-high); }
.risk-medium { color: var(--risk-medium); }
.risk-low { color: var(--risk-low); }

fieldset.ops { margin: 0 0 1rem; padding: 0; border: 0; min-width: 0; }
fieldset.ops legend { padding: 0; margin: 0 0 0.5rem; font-weight: 700; }
.op-row { display: flex; align-items: flex-start; gap: 0.75rem; min-height: 2.75rem; margin: 0 0 0.5rem; padding: 0.75rem; border: 1px solid var(--border); border-radius: 0.5rem; font-weight: 400; }
.op-row .op-main { min-width: 0; display: grid; gap: 0.25rem; }
ol.batch { list-style: none; margin: 0 0 1rem; padding: 0; display: grid; gap: 1rem; }
ul.results { margin: 0 0 1rem; padding-left: 1.25rem; }
.hint { margin: 0; color: var(--muted); font-size: 0.875rem; }
ul.passkeys { list-style: none; margin: 0 0 1rem; padding: 0; display: grid; gap: 0.75rem; }
.inline-form { display: flex; flex-wrap: wrap; align-items: flex-end; gap: 0.5rem; margin-top: 0.5rem; }
.inline-form > div { flex: 1 1 12rem; }
ol.codes { margin: 0.5rem 0 1rem; padding-left: 1.5rem; font-family: var(--mono); }

@media (max-width: 34rem) {
  .card { padding: 1.125rem; }
  dl.meta { grid-template-columns: 1fr; gap: 0.125rem 0; }
  dl.meta dd { margin-bottom: 0.5rem; }
  .actions button { flex-basis: 100%; }
}
@media (prefers-reduced-motion: no-preference) {
  button, input { transition: background-color 0.12s ease, border-color 0.12s ease; }
}
@media (forced-colors: active) {
  .card, .zone, .origin-card, .op-row, button, input, pre, dl.meta { border: 1px solid CanvasText; }
  .zone-untrusted { border-style: dashed; }
  :focus-visible { outline-color: Highlight; }
  .mark { color: CanvasText; }
  button.primary { background: ButtonFace; color: ButtonText; }
}
`;
