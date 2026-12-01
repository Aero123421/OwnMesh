import { authLocale, authMessages } from "./auth-i18n.ts";
import { htmlPage } from "./auth-ui.ts";
import { html } from "./html-safe.ts";
import { managedRequest } from "./owner-passkey-manage.ts";
import {
  OWNER_ID,
  clearOwnerCookies,
  newOwnerSession,
  ownerSessionCookie,
  type OwnerAuthEnv,
} from "./owner-session.ts";
import { MAX_OWNER_PASSKEYS } from "./owner-store.ts";
import {
  challengeResponse,
  clearPasskeyChallenge,
  newChallenge,
  ownerRegistrationOptions,
  passkeyChallengeId,
  passkeyError,
  passkeyLabel,
  passkeyRequest,
  registrationResponse,
  verifyOwnerRegistration,
} from "./owner-webauthn.ts";
import type { ControlPlaneStore } from "./store.ts";
import { base64UrlToBytes, json, nowIso, randomToken } from "./util.ts";

/**
 * One-time recovery codes (#354). A code is 160 random bits shown once; D1
 * keeps only HMAC-SHA256 under the session secret with its own context.
 * Redeeming a code registers a new passkey, advances the session epoch, and
 * ends every other session in one atomic store step.
 */

const RECOVERY_CONTEXT = "ownmesh.owner.recovery.v1:";
const RECOVERY_CODES_PER_BATCH = 10;
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function newRecoveryCode(): string {
  const random = crypto.getRandomValues(new Uint8Array(20));
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of random) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return out.match(/.{4}/g)!.join("-");
}

/** Canonical form: Crockford base32, case-insensitive, dashes and spaces ignored. */
export function normalizeRecoveryCode(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 64) return null;
  const code = value.toUpperCase().replace(/[\s-]/g, "").replace(/[IL]/g, "1").replace(/O/g, "0");
  return /^[0-9A-HJKMNP-TV-Z]{32}$/.test(code) ? code : null;
}

export async function recoveryCodeHash(secret: string, normalized: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(RECOVERY_CONTEXT + normalized)));
  return [...mac].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function generate(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string): Promise<Response> {
  const managed = await managedRequest(request, store, env, issuer);
  if (managed instanceof Response) return managed;
  const codes = Array.from({ length: RECOVERY_CODES_PER_BATCH }, newRecoveryCode);
  const hashed = await Promise.all(
    codes.map(async (code) => ({
      id: randomToken("orc_"),
      code_hash: await recoveryCodeHash(env.SESSION_SECRET!, normalizeRecoveryCode(code)!),
    })),
  );
  await store.owner.replaceRecoveryCodes(OWNER_ID, randomToken("orb_"), hashed, nowIso());
  return json({ ok: true, codes }, { noStore: true });
}

async function recoverOptions(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string): Promise<Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  const normalized = normalizeRecoveryCode(body.recovery_code);
  const label = passkeyLabel(body.label);
  if (label === null) return passkeyError("invalid_label", 400);
  const code = normalized ? await store.owner.findRecoveryCode(await recoveryCodeHash(env.SESSION_SECRET!, normalized)) : null;
  const userHandle = await store.owner.webauthnUserId(OWNER_ID);
  const userId = userHandle ? base64UrlToBytes(userHandle) : null;
  if (!code || code.principal_id !== OWNER_ID || !userHandle || !userId) return passkeyError("recovery_code_invalid", 401);
  const passkeys = await store.owner.listPasskeys(OWNER_ID);
  if (passkeys.length >= MAX_OWNER_PASSKEYS) return passkeyError("passkey_limit", 409);
  const options = await ownerRegistrationOptions(env, issuer, new Uint8Array(userId), passkeys);
  const challenge = newChallenge("recover_register", options.challenge, "/settings/passkeys", {
    webauthn_user_id: userHandle,
    principal_id: OWNER_ID,
    recovery_code_id: code.id,
    label,
  });
  if (!(await store.owner.putChallenge(challenge))) return passkeyError("too_many_attempts", 429);
  return challengeResponse({ options }, challenge.id);
}

async function recoverVerify(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string): Promise<Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  const response = registrationResponse(body);
  const challengeId = passkeyChallengeId(request);
  if (!response || !challengeId) return passkeyError("verification_failed", 400);
  const challenge = await store.owner.takeChallenge(challengeId, "recover_register");
  if (!challenge?.recovery_code_id) return passkeyError("challenge_expired", 400);
  const passkey = await verifyOwnerRegistration(env, issuer, response, challenge, challenge.label ?? "");
  if (!passkey) return passkeyError("verification_failed", 401);
  const session = await store.owner.redeemRecoveryCode({
    codeId: challenge.recovery_code_id,
    ceremonyId: challenge.id,
    passkey,
    session: newOwnerSession(request, passkey.credential_id),
  });
  if (!session) return passkeyError("recovery_code_invalid", 409);
  const headers = new Headers();
  for (const value of clearOwnerCookies()) headers.append("set-cookie", value);
  headers.append("set-cookie", await ownerSessionCookie(env, issuer, session));
  headers.append("set-cookie", clearPasskeyChallenge());
  return json({ ok: true, redirect: "/settings/passkeys" }, { noStore: true, headers });
}

const RECOVERY_ROUTES: Record<string, typeof generate> = {
  "/auth/passkey/recovery/generate": generate,
  "/auth/passkey/recover/options": recoverOptions,
  "/auth/passkey/recover/verify": recoverVerify,
};

export function isRecoveryPath(path: string): boolean {
  return Object.hasOwn(RECOVERY_ROUTES, path);
}

/** Recovery-code POST endpoints; null for any other path. */
export function routeRecovery(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
): Promise<Response> | null {
  const handler = request.method === "POST" ? RECOVERY_ROUTES[new URL(request.url).pathname] : undefined;
  return handler ? handler(request, store, env, issuer) : null;
}

/** GET /recover: no session needed, the recovery code is the credential. */
export function recoverPage(request: Request, issuer: string): Response {
  const locale = authLocale(request);
  const t = authMessages(locale).recover;
  const body = html`<form class="stack" data-passkey-form data-mode="register" data-endpoint="/auth/passkey/recover" data-fields="recovery_code label" data-after="redirect">
<div><label for="recovery_code">${t.codeLabel}</label><input id="recovery_code" name="recovery_code" class="mono" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" maxlength="64" required></div>
<div><label for="label">${t.labelLabel}</label><input id="label" name="label" maxlength="64"></div>
<button class="primary wide" type="submit">${t.submit}</button>
</form>
<p class="status" role="status" aria-live="polite" data-status></p>
<p class="note">${t.note}</p>`;
  return htmlPage({
    locale,
    title: t.title,
    eyebrow: t.eyebrow,
    heading: t.heading,
    intro: t.intro,
    body,
    footer: new URL(issuer).host,
    script: "passkey",
  });
}

