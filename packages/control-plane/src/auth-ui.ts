import { assetPath, WORDMARK_PATH } from "./auth-assets.ts";
import { authLocale, authMessages, type AuthLocale } from "./auth-i18n.ts";
import { html, jsonScriptBlock, type SafeHtml } from "./html-safe.ts";
import { applyNoStore } from "./util.ts";

/**
 * The page shell and response builder for every HTML page the control plane
 * serves. Each page states what it runs, and its CSP grants exactly that:
 *   none     no script at all
 *   script   the hashed built-in script (copy buttons, notifications)
 *   passkey  the script plus same-origin fetch for WebAuthn ceremonies
 * No page allows inline script or inline style.
 */
export type PageScript = "none" | "script" | "passkey";

export type PageSpec = {
  locale: AuthLocale;
  title: string;
  heading: string;
  eyebrow?: string;
  intro?: string;
  body: SafeHtml;
  footer?: string;
  script?: PageScript;
  /** Extra form-action origins: an OAuth consent posts back to the client's redirect origin. */
  formOrigins?: string[];
  /** Link the web app manifest and allow the service worker (approval notifications). */
  pwa?: boolean;
  /** Inert JSON handed to the script as `#auth-data`; localized strings ride here. */
  data?: Record<string, unknown>;
};

const PERMISSIONS_POLICY =
  "accelerometer=(), browsing-topics=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), " +
  "magnetometer=(), microphone=(), midi=(), payment=(), serial=(), usb=()";

export function pageCsp(script: PageScript, formOrigins: readonly string[] = [], pwa = false): string {
  const directives = [
    "default-src 'none'",
    "style-src 'self'",
    "img-src 'self'",
    `form-action ${["'self'", ...formOrigins].join(" ")}`,
    "frame-ancestors 'none'",
    "base-uri 'none'",
  ];
  if (script !== "none") directives.push("script-src 'self'");
  if (script === "passkey") directives.push("connect-src 'self'");
  if (pwa) directives.push("manifest-src 'self'", "worker-src 'self'");
  return directives.join("; ");
}

/** The origin an OAuth consent form may post back to, or none for a non-web redirect. */
export function consentFormOrigins(redirectUri: string): string[] {
  try {
    const redirect = new URL(redirectUri);
    return redirect.protocol === "https:" || redirect.protocol === "http:" ? [redirect.origin] : [];
  } catch {
    return [];
  }
}

/** Security headers every HTML response carries, whatever produced it. */
export function htmlSecurityHeaders(csp: string, init?: HeadersInit): Headers {
  const headers = applyNoStore(new Headers(init));
  headers.set("content-type", "text/html; charset=utf-8");
  headers.set("content-security-policy", csp);
  headers.set("cross-origin-opener-policy", "same-origin");
  headers.set("cross-origin-resource-policy", "same-origin");
  headers.set("permissions-policy", PERMISSIONS_POLICY);
  // `same-origin` keeps the Origin header on form POSTs (no-referrer would send
  // `Origin: null`) while suppressing Referer on redirects away from OwnMesh.
  headers.set("referrer-policy", "same-origin");
  headers.set("x-content-type-options", "nosniff");
  headers.set("x-frame-options", "DENY");
  return headers;
}

export function renderPage(spec: PageSpec): SafeHtml {
  const t = authMessages(spec.locale);
  const script = spec.script ?? "none";
  return html`<!doctype html>
<html lang="${spec.locale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>${spec.title}</title>
<link rel="stylesheet" href="${assetPath("auth.css")}">
<link rel="icon" type="image/svg+xml" href="${assetPath("wordmark.svg")}">
${spec.pwa ? html`<link rel="manifest" href="/manifest.webmanifest">
<link rel="apple-touch-icon" sizes="180x180" href="${assetPath("apple.png")}">` : ""}
</head>
<body>
<a class="skip" href="#main">${t.common.skipToContent}</a>
<header class="site-header"><span class="brand"><svg class="mark" viewBox="0 0 32 32" aria-hidden="true" focusable="false"><path d="${WORDMARK_PATH}"/></svg>OwnMesh</span></header>
<main id="main" tabindex="-1"><section class="card" aria-labelledby="page-title">
${spec.eyebrow ? html`<p class="eyebrow">${spec.eyebrow}</p>` : ""}
<h1 id="page-title">${spec.heading}</h1>
${spec.intro ? html`<p class="intro">${spec.intro}</p>` : ""}
${spec.body}
</section></main>
<footer class="site-footer"><p>${spec.footer ?? t.common.footerDefault}</p></footer>
${script === "none" ? "" : html`${jsonScriptBlock("auth-data", { strings: t.js, ...spec.data })}
<script src="${assetPath("passkey.js")}" defer></script>`}
</body>
</html>
`;
}

/** Render a page into a no-store response with its least-privilege CSP. */
export function htmlPage(spec: PageSpec, init: { status?: number; headers?: HeadersInit } = {}): Response {
  const csp = pageCsp(spec.script ?? "none", spec.formOrigins, spec.pwa);
  return new Response(String(renderPage(spec)), {
    status: init.status ?? 200,
    headers: htmlSecurityHeaders(csp, init.headers),
  });
}

/** The storage-outage page: same shell and headers, no script, retry hint. */
export function unavailablePage(request: Request): Response {
  const locale = authLocale(request);
  const t = authMessages(locale).unavailable;
  return htmlPage(
    { locale, title: t.title, heading: t.heading, intro: t.body, body: html`` },
    { status: 503, headers: { "retry-after": "60" } },
  );
}

/** Explicit HTML preference. Missing or wildcard-only Accept stays on the API contract. */
export function wantsBrowserHtml(request: Request): boolean {
  const types = (request.headers.get("accept") || "").toLowerCase().split(",");
  const preferred = types.map((type) => {
    const [media = "", ...params] = type.split(";").map((part) => part.trim());
    const quality = params.find((param) => param.startsWith("q="));
    return { media, weight: quality === undefined ? 1 : Number(quality.slice(2)) };
  }).filter(({ media, weight }) => (media === "text/html" || media === "application/json") && weight > 0 && weight <= 1)
    .sort((a, b) => b.weight - a.weight);
  return preferred[0]?.media === "text/html";
}

export function presentBrowserError(request: Request, response: Response): Response {
  if (response.status < 400 || !response.headers.get("content-type")?.startsWith("application/json")) return response;
  if (!wantsBrowserHtml(request)) return response;
  const locale = authLocale(request);
  const t = authMessages(locale);
  const failure = response.status === 503 ? t.unavailable : {
    title: t.common.requestFailed, heading: t.common.requestFailed, body: t.common.requestRecovery,
  };
  const headers = new Headers(response.headers);
  headers.delete("content-length");
  headers.append("vary", "Accept, Accept-Language");
  return htmlPage({
    locale, title: failure.title, heading: failure.heading, intro: failure.body, pwa: true,
    body: html`<ul><li><a href="/approve">${t.common.approvalLink}</a></li>
<li><a href="/settings/passkeys">${t.common.passkeysLink}</a></li></ul>`,
  }, { status: response.status, headers });
}
