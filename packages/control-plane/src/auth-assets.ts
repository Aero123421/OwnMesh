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

export type AssetName = "auth.css" | "passkey.js" | "wordmark.svg";

type Asset = { contentType: string; body: string; hash: string };

const FNV64_OFFSET = 0xcbf29ce484222325n;
const FNV64_PRIME = 0x100000001b3n;
const MASK64 = 0xffffffffffffffffn;

/** FNV-1a 64-bit over the UTF-8 bytes, as 16 lowercase hex digits. */
export function fnv1a64Hex(text: string): string {
  let hash = FNV64_OFFSET;
  for (const byte of new TextEncoder().encode(text)) {
    hash = ((hash ^ BigInt(byte)) * FNV64_PRIME) & MASK64;
  }
  return hash.toString(16).padStart(16, "0");
}

function asset(contentType: string, body: string): Asset {
  return { contentType, body, hash: fnv1a64Hex(body) };
}

const ASSETS: Record<AssetName, Asset> = {
  "auth.css": asset("text/css; charset=utf-8", AUTH_CSS),
  "passkey.js": asset("text/javascript; charset=utf-8", AUTH_CLIENT_JS),
  "wordmark.svg": asset("image/svg+xml; charset=utf-8", WORDMARK_SVG),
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
