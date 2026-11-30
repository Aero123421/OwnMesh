import { authLocale, authMessages } from "./auth-i18n.ts";
import { htmlPage } from "./auth-ui.ts";
import { html } from "./html-safe.ts";
import type { ControlPlaneStore } from "./store.ts";
import {
  APPROVE_LIST_CSRF_COOKIE,
  OWNER,
  OWNER_ID,
  OWNER_TENANT,
  clearOwnerCookies,
  cookieValue,
  issueApprovalPresence,
  openOwnerSession,
  ownerAuthConfigured,
  ownerSessionFromRequest,
  sameOriginBrowserPost,
  setCookie,
  type OwnerAuthEnv,
  type OwnerPrincipal,
  type OwnerSession,
} from "./owner-session.ts";
import {
  authenticationResponse,
  boundedText,
  challengeResponse,
  clearPasskeyChallenge,
  newChallenge,
  ownerAuthenticationOptions,
  ownerRegistrationOptions,
  ownerRpId,
  passkeyChallengeId,
  passkeyError,
  passkeyRequest,
  registrationResponse,
  verifyOwnerAssertion,
  verifyOwnerRegistration,
} from "./owner-webauthn.ts";
import { bytesToBase64Url, constantTimeEqual, json, nowIso, randomToken, sha256Hex } from "./util.ts";

const CSRF_COOKIE = "__Host-ownmesh_csrf";
const APPROVE_LIST_CSRF_TTL_SECONDS = 10 * 60;
const MAX_FORM_BYTES = 8 * 1024;
const PAYLOAD_HASH_RE = /^[0-9a-f]{64}$/i;

/** Hard cap on one passkey-bound approval set. */
export const MAX_BATCH_APPROVAL_IDS = 32;

export type ApprovalSelection =
  | { kind: "list" }
  | { kind: "single"; operationId: string }
  | { kind: "batch"; operationIds: string[] }
  | { kind: "invalid"; error: string };

/**
 * A same-origin path to return to after sign-in. The normalized result is
 * checked, not the raw input: `/.//evil.example` normalizes to `//evil.example`.
 */
export function safeReturnTo(raw: string | null, issuer: string, fallback = "/connect/chatgpt"): string {
  if (!raw || raw.length > 4096 || !raw.startsWith("/") || /[\u0000-\u001F\u007F\\]/.test(raw)) return fallback;
  try {
    const base = new URL(issuer);
    const target = new URL(raw, base);
    const path = `${target.pathname}${target.search}`;
    return target.origin === base.origin && path.startsWith("/") && !path.startsWith("//") ? path : fallback;
  } catch {
    return fallback;
  }
}

function validOperationId(value: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/.test(value);
}

/** Canonical lowercase SHA-256 hex, or null when the value is not a payload hash. */
export function payloadHashForCommitment(value: unknown): string | null {
  if (typeof value !== "string" || !PAYLOAD_HASH_RE.test(value)) return null;
  return value.toLowerCase();
}

/**
 * Parse `/approve` query selection.
 * `operation_id` (exactly one) and `ids` are mutually exclusive. Duplicate `ids`
 * are collapsed; order is sorted for the v2 commitment.
 */
export function parseApprovalSelection(url: URL): ApprovalSelection {
  const singles = url.searchParams.getAll("operation_id").filter((value) => value.length > 0);
  const rawIds = url.searchParams.getAll("ids").filter((value) => value.length > 0);
  if (singles.length > 0 && rawIds.length > 0) {
    return { kind: "invalid", error: "operation_id and ids are mutually exclusive" };
  }
  if (singles.length > 1) {
    return { kind: "invalid", error: "exactly one operation_id allowed" };
  }
  if (singles.length === 1) {
    return validOperationId(singles[0]!)
      ? { kind: "single", operationId: singles[0]! }
      : { kind: "invalid", error: "invalid operation_id" };
  }
  if (rawIds.length === 0) return { kind: "list" };
  const seen = new Set<string>();
  const operationIds: string[] = [];
  for (const id of rawIds) {
    if (!validOperationId(id)) return { kind: "invalid", error: "invalid ids" };
    if (seen.has(id)) continue;
    seen.add(id);
    operationIds.push(id);
  }
  if (operationIds.length > MAX_BATCH_APPROVAL_IDS) {
    return { kind: "invalid", error: `ids exceeds ${MAX_BATCH_APPROVAL_IDS}` };
  }
  operationIds.sort();
  return { kind: "batch", operationIds };
}

function parseApprovalTarget(target: string, issuer: string): ApprovalSelection | null {
  try {
    const url = new URL(target, issuer);
    if (url.origin !== new URL(issuer).origin || url.pathname !== "/approve") return null;
    const selection = parseApprovalSelection(url);
    return selection.kind === "invalid" ? null : selection;
  } catch {
    return null;
  }
}

export function approvalSelectionReturnTo(selection: Extract<ApprovalSelection, { kind: "single" | "batch" | "list" }>): string {
  if (selection.kind === "single") {
    return `/approve?operation_id=${encodeURIComponent(selection.operationId)}`;
  }
  if (selection.kind === "batch") {
    return `/approve?${selection.operationIds.map((id) => `ids=${encodeURIComponent(id)}`).join("&")}`;
  }
  return "/approve";
}

/**
 * SHA-256 of sorted `operation_id:payload_hash` lines. Hashes must be server-looked-up
 * 64-char hex; the client must not supply them.
 */
export async function approvalSetCommitment(
  entries: Array<{ operation_id: string; payload_hash: string }>,
): Promise<string | null> {
  if (entries.length < 1 || entries.length > MAX_BATCH_APPROVAL_IDS) return null;
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const entry of entries) {
    if (!validOperationId(entry.operation_id) || seen.has(entry.operation_id)) return null;
    const hash = payloadHashForCommitment(entry.payload_hash);
    if (!hash) return null;
    seen.add(entry.operation_id);
    lines.push(`${entry.operation_id}:${hash}`);
  }
  lines.sort();
  return sha256Hex(lines.join("\n"));
}

/**
 * Commitment over the approver's own pending operations. Called only after the
 * approver is authenticated, so it never reveals another principal's operations.
 */
export async function approvalCommitmentForIds(
  store: ControlPlaneStore,
  approver: { id: string; tenant_id: string },
  operationIds: string[],
): Promise<string | null> {
  if (operationIds.length < 1 || operationIds.length > MAX_BATCH_APPROVAL_IDS) return null;
  const entries: Array<{ operation_id: string; payload_hash: string }> = [];
  // #338: one IN (...) read; the commitment keeps the caller's id order.
  const byId = new Map((await store.getMcpOperationsByIds(operationIds)).map((op) => [op.operation_id, op]));
  for (const operationId of operationIds) {
    const op = byId.get(operationId);
    const hash = payloadHashForCommitment(op?.payload_hash);
    if (
      !op ||
      op.principal_id !== approver.id ||
      op.tenant_id !== approver.tenant_id ||
      op.status !== "approval_required" ||
      !hash
    ) {
      return null;
    }
    entries.push({ operation_id: operationId, payload_hash: hash });
  }
  return approvalSetCommitment(entries);
}

export function issueApproveListCsrf(): { token: string; header: string } {
  const token = randomToken("csrf_");
  return {
    token,
    header: setCookie(APPROVE_LIST_CSRF_COOKIE, token, APPROVE_LIST_CSRF_TTL_SECONDS, "Strict"),
  };
}

export function verifyApproveListCsrf(request: Request, token: string): boolean {
  const cookieToken = cookieValue(request, APPROVE_LIST_CSRF_COOKIE) || "";
  return Boolean(token && cookieToken && constantTimeEqual(token, cookieToken));
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(bytes);
  return bytes;
}

async function boundedForm(request: Request): Promise<URLSearchParams | null> {
  if (!(request.headers.get("content-type") || "").toLowerCase().startsWith("application/x-www-form-urlencoded")) {
    return null;
  }
  const declared = Number(request.headers.get("content-length") || "0");
  if (Number.isFinite(declared) && declared > MAX_FORM_BYTES) return null;
  const body = await request.text();
  if (new TextEncoder().encode(body).byteLength > MAX_FORM_BYTES) return null;
  return new URLSearchParams(body);
}

export function ownerLoginRedirect(request: Request, issuer: string): Response {
  const current = new URL(request.url);
  const login = new URL("/login", issuer);
  login.searchParams.set("return_to", `${current.pathname}${current.search}`);
  return new Response(null, { status: 302, headers: { location: login.toString() } });
}

export function ownerPresenceRedirect(request: Request, issuer: string): Response {
  const current = new URL(request.url);
  const selection = parseApprovalSelection(current);
  if (selection.kind !== "single" && selection.kind !== "batch") {
    return json({ error: "invalid_request", error_description: "operation_id or ids required" }, { status: 400, noStore: true });
  }
  const login = new URL("/login", issuer);
  login.searchParams.set("fresh", "1");
  login.searchParams.set("return_to", approvalSelectionReturnTo(selection));
  return new Response(null, { status: 302, headers: { location: login.toString() } });
}

function loginPage(
  request: Request,
  issuer: string,
  returnTo: string,
  fresh: ApprovalSelection | null,
  passkeys: { any: boolean; here: boolean; rpId: string },
): Response {
  const locale = authLocale(request);
  const t = authMessages(locale).login;
  const register = !passkeys.any;
  const freshIntro =
    fresh?.kind === "single" ? t.freshSingle(fresh.operationId) : fresh?.kind === "batch" ? t.freshBatch(fresh.operationIds.length) : null;
  const body = html`${passkeys.any && !passkeys.here ? html`<p class="alert">${t.domainChanged(passkeys.rpId)} <a href="/recover">${t.recoverLink}</a></p>` : ""}
<form class="stack" data-passkey-form data-mode="${register ? "register" : "authenticate"}" data-endpoint="${register ? "/auth/passkey/register" : "/auth/passkey"}" data-fields="${register ? "return_to owner_code" : "return_to"}" data-after="redirect">
<input type="hidden" name="return_to" value="${returnTo}">
${register ? html`<div><label for="owner_code">${t.ownerCode}</label><input id="owner_code" name="owner_code" type="password" autocomplete="off" minlength="20" maxlength="128" required></div>` : ""}
<button class="primary wide" type="submit">${register ? t.create : t.signIn}</button>
</form>
<p class="status" role="status" aria-live="polite" data-status></p>
<p class="note">${t.note}</p>
<details class="help"><summary>${t.helpSummary}</summary><p>${t.help}</p>${register ? "" : html`<p><a href="/recover">${t.recoverLink}</a></p>`}</details>`;
  return htmlPage({
    locale,
    title: t.title,
    eyebrow: freshIntro ? t.freshEyebrow : register ? t.eyebrowSetup : t.eyebrowSignIn,
    heading: freshIntro ? t.freshHeading : register ? t.headingSetup : t.headingSignIn,
    intro: freshIntro ?? (register ? t.introSetup : t.introSignIn),
    body,
    footer: new URL(issuer).host,
    script: "passkey",
  });
}

export async function handleOwnerLogin(
  request: Request,
  store: ControlPlaneStore,
  issuer: string,
  env: OwnerAuthEnv,
): Promise<Response> {
  if (!ownerAuthConfigured(env)) {
    return json({ error: "owner_auth_unavailable" }, { status: 503, noStore: true });
  }
  if (request.method !== "GET") return json({ error: "method_not_allowed" }, { status: 405, noStore: true });
  const url = new URL(request.url);
  const returnTo = safeReturnTo(url.searchParams.get("return_to"), issuer);
  const target = parseApprovalTarget(returnTo, issuer);
  const fresh = url.searchParams.get("fresh") === "1" && (target?.kind === "single" || target?.kind === "batch") ? target : null;
  try {
    if (!fresh && await ownerSessionFromRequest(request, store, env, issuer)) {
      return new Response(null, { status: 302, headers: { location: returnTo } });
    }
    const rpId = ownerRpId(env, issuer);
    const passkeys = await store.owner.listPasskeys(OWNER_ID);
    return loginPage(request, issuer, returnTo, fresh, {
      any: passkeys.length > 0,
      here: passkeys.some((passkey) => passkey.rp_id === rpId),
      rpId,
    });
  } catch {
    return json({ error: "owner_auth_schema_unavailable" }, { status: 503, noStore: true });
  }
}

async function presenceForReturnTo(
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
  session: OwnerSession,
  returnTo: string,
): Promise<string | null> {
  const selection = parseApprovalTarget(returnTo, issuer);
  if (selection?.kind === "single") {
    return issueApprovalPresence(env, issuer, session, { kind: "operation", operationId: selection.operationId });
  }
  if (selection?.kind !== "batch") return null;
  const commitment = await approvalCommitmentForIds(store, OWNER, selection.operationIds);
  return commitment ? issueApprovalPresence(env, issuer, session, { kind: "commitment", commitment }) : null;
}

/** Open the session for a verified passkey and add approval presence for an approval return. */
async function signedIn(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
  credentialId: string,
  returnTo: string,
): Promise<Response> {
  const opened = await openOwnerSession(request, store, env, issuer, credentialId);
  if (!opened) return passkeyError("verification_failed", 401);
  const headers = new Headers();
  headers.append("set-cookie", opened.cookie);
  headers.append("set-cookie", clearPasskeyChallenge());
  const presence = await presenceForReturnTo(store, env, issuer, opened.session, returnTo);
  if (presence) headers.append("set-cookie", presence);
  return json({ ok: true, redirect: returnTo }, { status: 200, noStore: true, headers });
}

/** First owner passkey, gated by the one-time owner code. */
export async function handleOwnerPasskeyRegistrationOptions(
  request: Request,
  store: ControlPlaneStore,
  issuer: string,
  env: OwnerAuthEnv,
): Promise<Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  const ownerCode = boundedText(body.owner_code, 128)?.trim() || "";
  if (!/^own_[A-Za-z0-9_-]{20,96}$/.test(ownerCode) || !constantTimeEqual(await sha256Hex(ownerCode), env.OWNER_TOKEN_HASH!)) {
    return passkeyError("bootstrap_denied", 401);
  }
  let existing: number;
  try {
    existing = (await store.owner.listPasskeys(OWNER_ID)).length;
  } catch {
    return passkeyError("owner_auth_schema_unavailable", 503);
  }
  if (existing > 0) return passkeyError("owner_already_registered", 409);
  await store.ensureBootstrapSeeded();
  if (!(await store.tenantExists(OWNER_TENANT))) return passkeyError("owner_tenant_unavailable", 503);
  await store.ensurePrincipal(OWNER_ID, "Owner", "human", OWNER_TENANT);
  const userId = randomBytes(32);
  const options = await ownerRegistrationOptions(env, issuer, userId, []);
  const challenge = newChallenge("register", options.challenge, safeReturnTo(boundedText(body.return_to, 4096), issuer), {
    webauthn_user_id: bytesToBase64Url(userId),
  });
  if (!(await store.owner.putChallenge(challenge))) return passkeyError("too_many_attempts", 429);
  return challengeResponse({ options }, challenge.id);
}

export async function handleOwnerPasskeyRegistrationVerify(
  request: Request,
  store: ControlPlaneStore,
  issuer: string,
  env: OwnerAuthEnv,
): Promise<Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  const response = registrationResponse(body);
  const challengeId = passkeyChallengeId(request);
  if (!response || !challengeId) return passkeyError("verification_failed", 400);
  const challenge = await store.owner.takeChallenge(challengeId, "register");
  if (!challenge) return passkeyError("challenge_expired", 400);
  const passkey = await verifyOwnerRegistration(env, issuer, response, challenge, "");
  if (!passkey) return passkeyError("verification_failed", 401);
  if (!(await store.owner.putInitialPasskey(passkey))) return passkeyError("owner_already_registered", 409);
  return signedIn(request, store, env, issuer, passkey.credential_id, challenge.return_to);
}

export async function handleOwnerPasskeyOptions(
  request: Request,
  store: ControlPlaneStore,
  issuer: string,
  env: OwnerAuthEnv,
): Promise<Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  let passkeys;
  try {
    passkeys = await store.owner.listPasskeys(OWNER_ID);
  } catch {
    return passkeyError("owner_auth_schema_unavailable", 503);
  }
  if (passkeys.length === 0) return passkeyError("owner_registration_required", 409);
  const options = await ownerAuthenticationOptions(env, issuer, passkeys);
  const challenge = newChallenge("authenticate", options.challenge, safeReturnTo(boundedText(body.return_to, 4096), issuer));
  if (!(await store.owner.putChallenge(challenge))) return passkeyError("too_many_attempts", 429);
  return challengeResponse({ options }, challenge.id);
}

export async function handleOwnerPasskeyVerify(
  request: Request,
  store: ControlPlaneStore,
  issuer: string,
  env: OwnerAuthEnv,
): Promise<Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  const response = authenticationResponse(body);
  const challengeId = passkeyChallengeId(request);
  if (!response || !challengeId) return passkeyError("verification_failed", 400);
  const challenge = await store.owner.takeChallenge(challengeId, "authenticate");
  if (!challenge) return passkeyError("challenge_expired", 400);
  const passkey = await verifyOwnerAssertion(store, env, issuer, response, challenge);
  if (typeof passkey === "string") return passkeyError(passkey, passkey === "verification_conflict" ? 409 : 401);
  return signedIn(request, store, env, issuer, passkey.credential_id, challenge.return_to);
}

/** End this browser's session on the server, then drop every owner cookie. */
export async function handleOwnerLogout(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
): Promise<Response> {
  if (request.method !== "POST" || !sameOriginBrowserPost(request, issuer)) {
    return json({ error: "origin_not_allowed" }, { status: 403, noStore: true });
  }
  const session = await ownerSessionFromRequest(request, store, env, issuer);
  if (session) await store.owner.revokeSession(session.sessionId);
  const headers = new Headers({ location: "/login", "cache-control": "no-store, no-cache" });
  for (const value of clearOwnerCookies()) headers.append("set-cookie", value);
  return new Response(null, { status: 303, headers });
}

export function chatGptOAuthClientId(redirectUri: string): string | null {
  try {
    const redirect = new URL(redirectUri);
    if (
      redirect.protocol !== "https:" ||
      redirect.hostname !== "chatgpt.com" ||
      redirect.username ||
      redirect.password ||
      redirect.search ||
      redirect.hash
    ) {
      return null;
    }
    const match = /^\/connector\/oauth\/([A-Za-z0-9_-]{8,64})$/.exec(redirect.pathname);
    return match ? `client_chatgpt_${match[1]!.toLowerCase()}` : null;
  } catch {
    return null;
  }
}

export function chatGptOAuthPair(clientId: string, redirectUri: string): boolean {
  // Current ChatGPT CIMD clients use one stable identity/callback pair when
  // RFC 9207 issuer identification is available. Keep this exact so the
  // refresh-token exception cannot be claimed by lookalike client metadata.
  if (
    clientId === "https://chatgpt.com/oauth/client.json" &&
    redirectUri === "https://chatgpt.com/connector_platform_oauth_redirect"
  ) {
    return true;
  }
  return chatGptOAuthClientId(redirectUri) === clientId;
}

function copyRow(label: string, id: string, value: string, copyLabel: string, copyText: string) {
  return html`<dt>${label}</dt><dd class="with-copy"><code id="${id}">${value}</code><button class="copy" type="button" data-copy-target="${id}" aria-label="${copyLabel}">${copyText}</button></dd>`;
}

export async function handleChatGptConnector(
  request: Request,
  store: ControlPlaneStore,
  issuer: string,
  principal: OwnerPrincipal,
): Promise<Response> {
  const locale = authLocale(request);
  const t = authMessages(locale).connect;
  const endpoint = `${issuer}/mcp`;
  if (request.method === "GET") {
    const csrf = randomToken("csrf_");
    const body = html`<dl class="meta">${copyRow(t.endpoint, "mcp-endpoint", endpoint, t.copyEndpoint, t.copy)}<dt>${t.clientType}</dt><dd>${t.clientTypeValue}</dd></dl>
<form class="stack" method="post" action="/connect/chatgpt"><input type="hidden" name="csrf_token" value="${csrf}">
<div><label for="callback">${t.callback}</label><input id="callback" name="callback" type="url" placeholder="https://chatgpt.com/connector/oauth/..." maxlength="256" required></div>
<button class="primary wide" type="submit">${t.submit}</button></form>
<p class="status" role="status" aria-live="polite" data-status></p>`;
    return htmlPage(
      { locale, title: t.title, eyebrow: t.eyebrow, heading: t.heading, intro: t.intro, body, footer: t.footer, script: "script" },
      { headers: { "set-cookie": setCookie(CSRF_COOKIE, csrf, 600, "Strict") } },
    );
  }
  if (request.method !== "POST") {
    return json({ error: "method_not_allowed" }, { status: 405, noStore: true });
  }
  if (!sameOriginBrowserPost(request, issuer)) {
    return json({ error: "origin_not_allowed" }, { status: 403, noStore: true });
  }
  const form = await boundedForm(request);
  if (!form) return json({ error: "invalid_request" }, { status: 400, noStore: true });
  const csrf = form.get("csrf_token") || "";
  const csrfCookie = cookieValue(request, CSRF_COOKIE) || "";
  if (!csrf || !csrfCookie || !constantTimeEqual(csrf, csrfCookie)) {
    return json({ error: "csrf_failed" }, { status: 403, noStore: true });
  }
  const callback = (form.get("callback") || "").trim();
  const clientId = chatGptOAuthClientId(callback);
  if (!clientId) {
    return json(
      { error: "invalid_chatgpt_callback", error_description: "Use the exact callback URL shown by ChatGPT." },
      { status: 400, noStore: true },
    );
  }
  await store.putClient({
    client_id: clientId,
    tenant_id: principal.tenant_id,
    client_name: "ChatGPT",
    redirect_uris: [callback],
    created_at: nowIso(),
  });
  const body = html`<dl class="meta">${copyRow(t.clientId, "client-id", clientId, t.copyClientId, t.copy)}${copyRow(t.endpoint, "mcp-endpoint", endpoint, t.copyEndpoint, t.copy)}<dt>${t.authentication}</dt><dd>OAuth 2.1 / PKCE S256</dd></dl>
<p class="note">${t.noSecret}</p>
<p class="status" role="status" aria-live="polite" data-status></p>`;
  return htmlPage(
    { locale, title: t.readyTitle, eyebrow: t.eyebrow, heading: t.readyHeading, intro: t.readyIntro, body, footer: t.footer, script: "script" },
    { status: 201 },
  );
}
