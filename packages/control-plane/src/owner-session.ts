import type { NewOwnerSession, OwnerSessionRecord } from "./owner-store.ts";
import type { ControlPlaneStore } from "./store.ts";
import { base64UrlToBytes, bytesToBase64Url, nowIso, randomToken } from "./util.ts";

/**
 * Owner sessions and presence proofs (#327, #354).
 *
 * The session cookie names a D1 `owner_sessions` row and is valid only while
 * that row is live: logout, passkey removal, recovery, and revoke-all end it on
 * the server. Presence proofs are short-lived step-up results bound to the
 * session that earned them, so ending the session also ends its presence.
 * Every token kind signs under its own HMAC context; none verifies as another.
 */

export type OwnerAuthEnv = {
  SESSION_SECRET?: string;
  OWNER_TOKEN_HASH?: string;
  /** Optional WebAuthn RP ID: a registrable suffix of the issuer host (domain moves). */
  WEBAUTHN_RP_ID?: string;
};

export type OwnerPrincipal = {
  id: string;
  tenant_id: string;
  display_name: string;
};

/** An authenticated owner request: the principal and the server-side session it rides on. */
export type OwnerSession = {
  principal: OwnerPrincipal;
  sessionId: string;
  credentialId: string;
};

export type PresenceBinding =
  | { kind: "operation"; operationId: string }
  | { kind: "commitment"; commitment: string };

export const OWNER_ID = "prin_owner";
export const OWNER_TENANT = "ten_default";
export const OWNER: OwnerPrincipal = { id: OWNER_ID, tenant_id: OWNER_TENANT, display_name: "Owner" };

const SESSION_COOKIE = "__Host-ownmesh_owner";
const PRESENCE_COOKIE = "__Host-ownmesh_presence";
const MANAGE_COOKIE = "__Host-ownmesh_manage";
export const APPROVE_LIST_CSRF_COOKIE = "__Host-ownmesh_approve_list";
const SESSION_TTL_SECONDS = 7 * 24 * 60 * 60;
const PRESENCE_TTL_SECONDS = 5 * 60;

const CONTEXT = {
  session: "ownmesh.owner.session.v2:",
  approve: "ownmesh.owner.presence.v1:",
  approveSet: "ownmesh.owner.presence.v2:",
  manage: "ownmesh.owner.presence.manage.v1:",
} as const;

type TokenKind = keyof typeof CONTEXT;

type Claims = {
  v: number;
  purpose?: string;
  sid: string;
  sub: string;
  tenant: string;
  aud: string;
  exp: number;
  nonce: string;
  operation_id?: string;
  commitment?: string;
};

export function ownerAuthConfigured(env: OwnerAuthEnv): boolean {
  return Boolean(
    env.SESSION_SECRET &&
      new TextEncoder().encode(env.SESSION_SECRET).byteLength >= 32 &&
      env.OWNER_TOKEN_HASH &&
      /^[0-9a-f]{64}$/.test(env.OWNER_TOKEN_HASH),
  );
}

/** A state-changing browser request that provably comes from the issuer's own pages. */
export function sameOriginBrowserPost(request: Request, issuer: string): boolean {
  const expected = new URL(issuer).origin;
  const origin = request.headers.get("origin");
  if (origin) {
    try {
      return new URL(origin).origin === expected;
    } catch {
      return false;
    }
  }
  // Some browser form submissions omit Origin. Sec-Fetch-Site is
  // browser-controlled and is the primary fallback for those submissions.
  const fetchSite = request.headers.get("sec-fetch-site");
  if (fetchSite) return fetchSite === "same-origin";
  // Older clients without Fetch Metadata may fall back to an exact Referer.
  try {
    return new URL(request.headers.get("referer") || "").origin === expected;
  } catch {
    return false;
  }
}

export function cookieValue(request: Request, name: string): string | null {
  for (const part of (request.headers.get("cookie") || "").split(";")) {
    const index = part.indexOf("=");
    if (index > 0 && part.slice(0, index).trim() === name) return part.slice(index + 1).trim();
  }
  return null;
}

export function setCookie(name: string, value: string, maxAge: number, sameSite: "Lax" | "Strict"): string {
  return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=${sameSite}; Max-Age=${maxAge}`;
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

async function signToken(secret: string, kind: TokenKind, claims: Claims): Promise<string> {
  const body = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(claims)));
  const signed = new TextEncoder().encode(CONTEXT[kind] + body);
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(secret), signed));
  return `${body}.${bytesToBase64Url(signature)}`;
}

async function verifyToken(
  env: OwnerAuthEnv,
  issuer: string,
  kind: TokenKind,
  token: string | null,
  ttlSeconds: number,
): Promise<Partial<Claims> | null> {
  if (!ownerAuthConfigured(env) || !token || token.length > 2048) return null;
  const [body, signature, extra] = token.split(".");
  const bodyBytes = body ? base64UrlToBytes(body) : null;
  const signatureBytes = signature ? base64UrlToBytes(signature) : null;
  if (!bodyBytes || !signatureBytes || extra !== undefined) return null;
  const signed = new TextEncoder().encode(CONTEXT[kind] + body);
  if (!(await crypto.subtle.verify("HMAC", await hmacKey(env.SESSION_SECRET!), signatureBytes, signed))) return null;
  let claims: Partial<Claims>;
  try {
    claims = JSON.parse(new TextDecoder().decode(bodyBytes)) as Partial<Claims>;
  } catch {
    return null;
  }
  const now = Date.now();
  const valid =
    claims.sub === OWNER_ID &&
    claims.tenant === OWNER_TENANT &&
    claims.aud === new URL(issuer).origin &&
    typeof claims.sid === "string" &&
    typeof claims.exp === "number" &&
    claims.exp > now &&
    claims.exp <= now + ttlSeconds * 1000 + 60_000 &&
    typeof claims.nonce === "string" &&
    claims.nonce.length >= 16;
  return valid ? claims : null;
}

function claimsFor(issuer: string, sessionId: string, ttlSeconds: number, prefix: string): Claims {
  return {
    v: 1,
    sid: sessionId,
    sub: OWNER_ID,
    tenant: OWNER_TENANT,
    aud: new URL(issuer).origin,
    exp: Date.now() + ttlSeconds * 1000,
    nonce: randomToken(prefix).slice(0, 40),
  };
}

/** Coarse platform hint shown next to a session; never the raw User-Agent. */
function userAgentHint(request: Request): string {
  const ua = request.headers.get("user-agent") || "";
  const platforms: Array<[RegExp, string]> = [
    [/iPhone|iPad|iPod/, "iOS"],
    [/Android/, "Android"],
    [/CrOS/, "ChromeOS"],
    [/Mac OS X|Macintosh/, "macOS"],
    [/Windows/, "Windows"],
    [/Linux/, "Linux"],
  ];
  return platforms.find(([pattern]) => pattern.test(ua))?.[1] ?? "";
}

export async function ownerSessionFromRequest(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
): Promise<OwnerSession | null> {
  const claims = await verifyToken(env, issuer, "session", cookieValue(request, SESSION_COOKIE), SESSION_TTL_SECONDS);
  if (claims?.v !== 2) return null;
  const record = await store.owner.getSession(claims.sid!, Date.now());
  if (!record || record.principal_id !== OWNER_ID) return null;
  return { principal: OWNER, sessionId: record.id, credentialId: record.credential_id };
}

export async function ownerPrincipalFromRequest(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
): Promise<OwnerPrincipal | null> {
  return (await ownerSessionFromRequest(request, store, env, issuer))?.principal ?? null;
}

/** A new owner session row for the passkey that just verified. */
export function newOwnerSession(request: Request, credentialId: string): NewOwnerSession {
  return {
    id: randomToken("os_"),
    principal_id: OWNER_ID,
    credential_id: credentialId,
    user_agent_hint: userAgentHint(request),
    created_at: nowIso(),
    expires_at: Date.now() + SESSION_TTL_SECONDS * 1000,
  };
}

/** The session cookie that names a live `owner_sessions` row. */
export async function ownerSessionCookie(env: OwnerAuthEnv, issuer: string, record: OwnerSessionRecord): Promise<string> {
  const claims = { ...claimsFor(issuer, record.id, SESSION_TTL_SECONDS, "s_"), v: 2, exp: record.expires_at };
  return setCookie(SESSION_COOKIE, await signToken(env.SESSION_SECRET!, "session", claims), SESSION_TTL_SECONDS, "Lax");
}

/**
 * Open a server-side session for a passkey that just verified, and end the
 * session the request carried (re-authentication rotates the session).
 */
export async function openOwnerSession(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
  credentialId: string,
): Promise<{ cookie: string; session: OwnerSession } | null> {
  const previous = await ownerSessionFromRequest(request, store, env, issuer);
  const record = await store.owner.createSession(newOwnerSession(request, credentialId));
  if (!record) return null;
  if (previous) await store.owner.revokeSession(previous.sessionId);
  return {
    cookie: await ownerSessionCookie(env, issuer, record),
    session: { principal: OWNER, sessionId: record.id, credentialId },
  };
}

function bindingClaims(binding: PresenceBinding): Pick<Claims, "v" | "operation_id" | "commitment"> | null {
  if (binding.kind === "operation") {
    return /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(binding.operationId)
      ? { v: 1, operation_id: binding.operationId }
      : null;
  }
  return /^[0-9a-f]{64}$/.test(binding.commitment) ? { v: 2, commitment: binding.commitment } : null;
}

/** Presence for one exact approval (operation id or set commitment), bound to the session. */
export async function issueApprovalPresence(
  env: OwnerAuthEnv,
  issuer: string,
  session: OwnerSession,
  binding: PresenceBinding,
): Promise<string | null> {
  const bound = bindingClaims(binding);
  if (!ownerAuthConfigured(env) || !bound) return null;
  const claims = { ...claimsFor(issuer, session.sessionId, PRESENCE_TTL_SECONDS, "p_"), ...bound, purpose: "approve" };
  const kind = binding.kind === "operation" ? "approve" : "approveSet";
  return setCookie(PRESENCE_COOKIE, await signToken(env.SESSION_SECRET!, kind, claims), PRESENCE_TTL_SECONDS, "Strict");
}

export async function hasApprovalPresence(
  request: Request,
  env: OwnerAuthEnv,
  issuer: string,
  session: OwnerSession,
  binding: PresenceBinding,
): Promise<boolean> {
  const bound = bindingClaims(binding);
  if (!bound) return false;
  const kind = binding.kind === "operation" ? "approve" : "approveSet";
  const claims = await verifyToken(env, issuer, kind, cookieValue(request, PRESENCE_COOKIE), PRESENCE_TTL_SECONDS);
  return Boolean(
    claims &&
      claims.v === bound.v &&
      claims.purpose === "approve" &&
      claims.sid === session.sessionId &&
      claims.operation_id === bound.operation_id &&
      claims.commitment === bound.commitment,
  );
}

/** Step-up for passkey and recovery-code management; separate cookie and HMAC context. */
export async function issueManagePresence(env: OwnerAuthEnv, issuer: string, session: OwnerSession): Promise<string> {
  const claims = { ...claimsFor(issuer, session.sessionId, PRESENCE_TTL_SECONDS, "m_"), purpose: "manage_passkeys" };
  return setCookie(MANAGE_COOKIE, await signToken(env.SESSION_SECRET!, "manage", claims), PRESENCE_TTL_SECONDS, "Strict");
}

export async function hasManagePresence(
  request: Request,
  env: OwnerAuthEnv,
  issuer: string,
  session: OwnerSession,
): Promise<boolean> {
  const claims = await verifyToken(env, issuer, "manage", cookieValue(request, MANAGE_COOKIE), PRESENCE_TTL_SECONDS);
  return claims?.v === 1 && claims.purpose === "manage_passkeys" && claims.sid === session.sessionId;
}

/** Spend the approval presence once its decision is submitted. */
export function clearApprovalPresence(): string {
  return setCookie(PRESENCE_COOKIE, "", 0, "Strict");
}

/** Set-Cookie values that drop every owner cookie in this browser. */
export function clearOwnerCookies(): string[] {
  return [
    setCookie(SESSION_COOKIE, "", 0, "Lax"),
    clearApprovalPresence(),
    setCookie(MANAGE_COOKIE, "", 0, "Strict"),
    setCookie(APPROVE_LIST_CSRF_COOKIE, "", 0, "Strict"),
  ];
}
