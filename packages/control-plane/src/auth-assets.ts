import { AUTH_CLIENT_JS } from "./auth-client-js.ts";
import { AUTH_CSS } from "./auth-css.ts";

/**
 * Built-in, content-addressed browser assets. The Worker bundle is the only
 * source: no build step, no storage, no CDN. A path embeds the FNV-1a 64-bit
 * hash of its content, so every response can be cached forever and a changed
 * asset is a new URL.
 */

/** Isometric cube: the mesh mark. Pages inline it; the SVG asset wraps the same path. */
export const WORDMARK_PATH = "M16 3 27 9.5v13L16 29 5 22.5v-13zM5 9.5 16 16l11-6.5M16 16v13";

const WORDMARK_SVG =
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32" color="#5b72e8" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><title>OwnMesh</title><path d="${WORDMARK_PATH}"/></svg>\n`;

// Rasterized OwnMesh mark for the iOS home screen.
const APPLE_TOUCH_ICON = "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";

export type AssetName = "auth.css" | "passkey.js" | "wordmark.svg" | "apple.png";

type Asset = { contentType: string; body: string | Uint8Array<ArrayBuffer>; hash: string };

const FNV64_OFFSET = 0xcbf29ce484222325n;
const FNV64_PRIME = 0x100000001b3n;
const MASK64 = 0xffffffffffffffffn;

/** FNV-1a 64-bit over the UTF-8 bytes, as 16 lowercase hex digits. */
export function fnv1a64Hex(value: string | Uint8Array): string {
  let hash = FNV64_OFFSET;
  const bytes = typeof value === "string" ? new TextEncoder().encode(value) : value;
  for (const byte of bytes) {
    hash = ((hash ^ BigInt(byte)) * FNV64_PRIME) & MASK64;
  }
  return hash.toString(16).padStart(16, "0");
}

function asset(contentType: string, body: Asset["body"]): Asset {
  return { contentType, body, hash: fnv1a64Hex(body) };
}

const ASSETS: Record<AssetName, Asset> = {
  "auth.css": asset("text/css; charset=utf-8", AUTH_CSS),
  "passkey.js": asset("text/javascript; charset=utf-8", AUTH_CLIENT_JS),
  "wordmark.svg": asset("image/svg+xml; charset=utf-8", WORDMARK_SVG),
  "apple.png": asset("image/png", Uint8Array.from(atob(APPLE_TOUCH_ICON), (char) => char.charCodeAt(0))),
};

/** `/assets/<stem>.<hash>.<ext>` for a built-in asset. */
export function assetPath(name: AssetName): string {
  const dot = name.lastIndexOf(".");
  return `/assets/${name.slice(0, dot)}.${ASSETS[name].hash}${name.slice(dot)}`;
}

const ASSET_PATH = /^\/assets\/([a-z]+)\.([0-9a-f]{16})\.([a-z]+)$/;
const IMMUTABLE = "public, max-age=31536000, immutable";

function baseHeaders(name: AssetName, hash: string): Headers {
  const headers = new Headers({
    "cache-control": IMMUTABLE,
    etag: `"${hash}"`,
    "cross-origin-resource-policy": "same-origin",
    "x-content-type-options": "nosniff",
  });
  if (name === "wordmark.svg") headers.set("content-security-policy", "default-src 'none'; sandbox");
  return headers;
}

function notFound(): Response {
  return new Response("not found", {
    status: 404,
    headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8", "x-content-type-options": "nosniff" },
  });
}

function etagMatches(header: string | null, hash: string): boolean {
  if (!header) return false;
  return header.split(",").some((token) => {
    const value = token.trim().replace(/^W\//, "");
    return value === "*" || value === `"${hash}"`;
  });
}

/** Serve `/assets/*`. Returns null for any other path so the router can continue. */
export function serveAsset(request: Request): Response | null {
  const url = new URL(request.url);
  if (!url.pathname.startsWith("/assets/")) return null;
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(null, { status: 405, headers: { allow: "GET, HEAD", "cache-control": "no-store" } });
  }
  const match = ASSET_PATH.exec(url.pathname);
  const name = match ? (`${match[1]}.${match[3]}` as AssetName) : null;
  const found = name && Object.hasOwn(ASSETS, name) ? ASSETS[name] : null;
  if (!name || !found || found.hash !== match![2]) return notFound();
  const headers = baseHeaders(name, found.hash);
  if (etagMatches(request.headers.get("if-none-match"), found.hash)) {
    return new Response(null, { status: 304, headers });
  }
  headers.set("content-type", found.contentType);
  return new Response(request.method === "HEAD" ? null : found.body, { status: 200, headers });
}
