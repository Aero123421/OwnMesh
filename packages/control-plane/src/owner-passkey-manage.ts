import { authLocale, authMessages } from "./auth-i18n.ts";
import { htmlPage } from "./auth-ui.ts";
import { html } from "./html-safe.ts";
import { ownerLoginRedirect } from "./owner-auth.ts";
import {
  OWNER_ID,
  clearOwnerCookies,
  hasManagePresence,
  issueManagePresence,
  ownerSessionFromRequest,
  sameOriginBrowserPost,
  type OwnerAuthEnv,
  type OwnerSession,
} from "./owner-session.ts";
import { MAX_OWNER_PASSKEYS, type OwnerPasskeyRecord } from "./owner-store.ts";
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
  passkeyLabel,
  passkeyRequest,
  registrationResponse,
  verifyOwnerAssertion,
  verifyOwnerRegistration,
} from "./owner-webauthn.ts";
import type { ControlPlaneStore } from "./store.ts";
import { base64UrlToBytes, json } from "./util.ts";
import { vapidPublicKey, type PushEnv } from "./web-push.ts";

/**
 * `/settings/passkeys` and the passkey management API (#354). Every change
 * needs the owner's server-side session plus a five-minute `manage_passkeys`
 * presence earned by a fresh passkey assertion in that same session.
 */

type ManageEnv = OwnerAuthEnv & PushEnv;
type Managed = { session: OwnerSession; body: Record<string, unknown> };

/** Same-origin JSON from a live owner session, optionally holding the manage presence. */
export async function managedRequest(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
  requirePresence = true,
): Promise<Managed | Response> {
  const body = await passkeyRequest(request, env, issuer);
  if (body instanceof Response) return body;
  const session = await ownerSessionFromRequest(request, store, env, issuer);
  if (!session) return passkeyError("unauthorized", 401);
  if (requirePresence && !(await hasManagePresence(request, env, issuer, session))) {
    return passkeyError("step_up_required", 403);
  }
  return { session, body };
}

const ok = (headers?: Headers) => json({ ok: true }, { noStore: true, headers });

async function stepUpOptions(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string) {
  const managed = await managedRequest(request, store, env, issuer, false);
  if (managed instanceof Response) return managed;
  const options = await ownerAuthenticationOptions(env, issuer, await store.owner.listPasskeys(OWNER_ID));
  const challenge = newChallenge("step_up_manage", options.challenge, "/settings/passkeys", {
    principal_id: OWNER_ID,
    session_id: managed.session.sessionId,
  });
  if (!(await store.owner.putChallenge(challenge))) return passkeyError("too_many_attempts", 429);
  return challengeResponse({ options }, challenge.id);
}

async function stepUpVerify(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string) {
  const managed = await managedRequest(request, store, env, issuer, false);
  if (managed instanceof Response) return managed;
  const response = authenticationResponse(managed.body);
  const challengeId = passkeyChallengeId(request);
  if (!response || !challengeId) return passkeyError("verification_failed", 400);
  const challenge = await store.owner.takeChallenge(challengeId, "step_up_manage");
  if (!challenge || challenge.session_id !== managed.session.sessionId) return passkeyError("challenge_expired", 400);
  const passkey = await verifyOwnerAssertion(store, env, issuer, response, challenge);
  if (typeof passkey === "string") return passkeyError(passkey, passkey === "verification_conflict" ? 409 : 401);
  const headers = new Headers();
  headers.append("set-cookie", await issueManagePresence(env, issuer, managed.session));
  headers.append("set-cookie", clearPasskeyChallenge());
  return ok(headers);
}

async function addOptions(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string) {
  const managed = await managedRequest(request, store, env, issuer);
  if (managed instanceof Response) return managed;
  const label = passkeyLabel(managed.body.label);
  if (label === null) return passkeyError("invalid_label", 400);
  const passkeys = await store.owner.listPasskeys(OWNER_ID);
  if (passkeys.length >= MAX_OWNER_PASSKEYS) return passkeyError("passkey_limit", 409);
  const userHandle = await store.owner.webauthnUserId(OWNER_ID);
  const userId = userHandle ? base64UrlToBytes(userHandle) : null;
  if (!userHandle || !userId) return passkeyError("owner_registration_required", 409);
  const options = await ownerRegistrationOptions(env, issuer, new Uint8Array(userId), passkeys);
  const challenge = newChallenge("add_passkey", options.challenge, "/settings/passkeys", {
    webauthn_user_id: userHandle,
    principal_id: OWNER_ID,
    session_id: managed.session.sessionId,
    label,
  });
  if (!(await store.owner.putChallenge(challenge))) return passkeyError("too_many_attempts", 429);
  return challengeResponse({ options }, challenge.id);
}

async function addVerify(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string) {
  const managed = await managedRequest(request, store, env, issuer);
  if (managed instanceof Response) return managed;
  const response = registrationResponse(managed.body);
  const challengeId = passkeyChallengeId(request);
  if (!response || !challengeId) return passkeyError("verification_failed", 400);
  const challenge = await store.owner.takeChallenge(challengeId, "add_passkey");
  if (!challenge || challenge.session_id !== managed.session.sessionId) return passkeyError("challenge_expired", 400);
  const passkey = await verifyOwnerRegistration(env, issuer, response, challenge, challenge.label ?? "");
  if (!passkey) return passkeyError("verification_failed", 401);
  if (!(await store.owner.addPasskey(passkey))) return passkeyError("passkey_limit", 409);
  const headers = new Headers({ "set-cookie": clearPasskeyChallenge() });
  return ok(headers);
}

async function rename(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string) {
  const managed = await managedRequest(request, store, env, issuer);
  if (managed instanceof Response) return managed;
  const credentialId = boundedText(managed.body.credential_id, 1024);
  const label = passkeyLabel(managed.body.label, true);
  if (!credentialId) return passkeyError("invalid_request", 400);
  if (label === null) return passkeyError("invalid_label", 400);
  return (await store.owner.renamePasskey(OWNER_ID, credentialId, label)) ? ok() : passkeyError("not_found", 404);
}

async function remove(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string) {
  const managed = await managedRequest(request, store, env, issuer);
  if (managed instanceof Response) return managed;
  const credentialId = boundedText(managed.body.credential_id, 1024);
  if (!credentialId) return passkeyError("invalid_request", 400);
  if (!(await store.owner.deletePasskey(OWNER_ID, credentialId, ownerRpId(env, issuer)))) {
    const exists = (await store.owner.getPasskey(credentialId))?.principal_id === OWNER_ID;
    return exists ? passkeyError("last_passkey", 409) : passkeyError("not_found", 404);
  }
  if (credentialId !== managed.session.credentialId) return ok();
  // Removing the passkey this session signed in with ends this session too.
  const headers = new Headers();
  for (const value of clearOwnerCookies()) headers.append("set-cookie", value);
  return json({ ok: true, signed_out: true }, { noStore: true, headers });
}

/** End every owner session: advance the epoch, delete the rows, drop this browser's cookies. */
async function revokeAll(request: Request, store: ControlPlaneStore, env: OwnerAuthEnv, issuer: string) {
  if (!sameOriginBrowserPost(request, issuer)) return passkeyError("origin_not_allowed", 403);
  const session = await ownerSessionFromRequest(request, store, env, issuer);
  if (!session) return passkeyError("unauthorized", 401);
  await store.owner.revokeAllSessions(OWNER_ID);
  const headers = new Headers({ location: "/login", "cache-control": "no-store, no-cache" });
  for (const value of clearOwnerCookies()) headers.append("set-cookie", value);
  return new Response(null, { status: 303, headers });
}

const MANAGE_ROUTES: Record<string, typeof rename> = {
  "/auth/passkey/manage/step-up/options": stepUpOptions,
  "/auth/passkey/manage/step-up/verify": stepUpVerify,
  "/auth/passkey/manage/add/options": addOptions,
  "/auth/passkey/manage/add/verify": addVerify,
  "/auth/passkey/manage/rename": rename,
  "/auth/passkey/manage/delete": remove,
  "/auth/sessions/revoke-all": revokeAll,
};

export function isPasskeyManagementPath(path: string): boolean {
  return Object.hasOwn(MANAGE_ROUTES, path);
}

/** Passkey management POST endpoints; null for any other path. */
export function routePasskeyManagement(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
): Promise<Response> | null {
  const handler = request.method === "POST" ? MANAGE_ROUTES[new URL(request.url).pathname] : undefined;
  return handler ? handler(request, store, env, issuer) : null;
}

function passkeyRow(
  t: ReturnType<typeof authMessages>["settings"],
  passkey: OwnerPasskeyRecord,
  index: number,
  context: { manage: boolean; rpId: string; current: string; removable: boolean },
) {
  const facts = [
    passkey.device_type === "multiDevice" ? t.synced : t.deviceBound,
    `${t.added} ${passkey.created_at.slice(0, 10)}`,
    `${t.lastUsed} ${passkey.last_used_at ? passkey.last_used_at.slice(0, 10) : t.never}`,
  ].join(" · ");
  const id = passkey.credential_id;
  return html`<li class="op-row"><div class="op-main">
<strong>${passkey.label || t.unnamed}</strong><span class="hint">${facts}</span>
${passkey.rp_id === context.rpId ? "" : html`<span class="hint">${t.otherDomain(passkey.rp_id || "?")}</span>`}
${id === context.current ? html`<span class="badge">${t.thisSession}</span>` : ""}
${context.manage ? html`<form class="inline-form" data-json-action data-endpoint="/auth/passkey/manage/rename" data-fields="credential_id label"><input type="hidden" name="credential_id" value="${id}"><div><label for="label-${index}">${t.nameLabel}</label><input id="label-${index}" name="label" maxlength="64" required value="${passkey.label}"></div><button type="submit">${t.rename}</button></form>
<form class="inline-form" data-json-action data-endpoint="/auth/passkey/manage/delete" data-fields="credential_id"><input type="hidden" name="credential_id" value="${id}"><button class="danger" type="submit"${context.removable ? "" : " disabled"}>${t.remove}</button>${context.removable ? "" : html`<span class="hint">${t.lastPasskey}</span>`}</form>` : ""}
</div></li>`;
}

/** GET /settings/passkeys for the signed-in owner. */
export async function handlePasskeySettings(
  request: Request,
  store: ControlPlaneStore,
  env: ManageEnv,
  issuer: string,
): Promise<Response> {
  const session = await ownerSessionFromRequest(request, store, env, issuer);
  if (!session) return ownerLoginRedirect(request, issuer);
  const locale = authLocale(request);
  const t = authMessages(locale).settings;
  const manage = await hasManagePresence(request, env, issuer, session);
  const rpId = ownerRpId(env, issuer);
  const now = Date.now();
  const [passkeys, sessions, recoveryCount, subscriptions] = await Promise.all([
    store.owner.listPasskeys(OWNER_ID),
    store.owner.listSessions(OWNER_ID, now),
    store.owner.countRecoveryCodes(OWNER_ID),
    store.owner.listPushSubscriptions(OWNER_ID),
  ]);
  const hereCount = passkeys.filter((passkey) => passkey.rp_id === rpId).length;
  const pushKey = vapidPublicKey(env);
  const rows = passkeys.map((passkey, index) =>
    passkeyRow(t, passkey, index, {
      manage,
      rpId,
      current: session.credentialId,
      removable: passkey.rp_id !== rpId || hereCount > 1,
    })
  );
  const body = html`${manage
    ? html`<p class="badge">${t.stepUpActive}</p>`
    : html`<form data-passkey-form data-mode="authenticate" data-endpoint="/auth/passkey/manage/step-up" data-after="reload"><p class="note">${t.stepUpNote}</p><div class="actions"><button class="primary" type="submit">${t.stepUp}</button></div></form>`}
<p class="status" role="status" aria-live="polite" data-status></p>
<h2>${t.passkeysHeading}</h2>
<ul class="passkeys">${rows}</ul>
${manage ? html`<h2>${t.addHeading}</h2>
<form class="stack" data-passkey-form data-mode="register" data-endpoint="/auth/passkey/manage/add" data-fields="label" data-after="reload"><div><label for="new-label">${t.addLabel}</label><input id="new-label" name="label" maxlength="64"></div><button class="primary" type="submit"${passkeys.length >= MAX_OWNER_PASSKEYS ? " disabled" : ""}>${t.add}</button></form>
<p class="hint">${t.limit(MAX_OWNER_PASSKEYS)}</p>` : ""}
<h2>${t.recoveryHeading}</h2>
<p>${t.recoveryIntro}</p><p class="hint">${t.recoveryCount(recoveryCount)}</p>
${manage ? html`<form data-recovery-form data-endpoint="/auth/passkey/recovery/generate"><p class="note">${t.recoveryWarning}</p><div class="actions"><button type="submit">${t.recoveryGenerate}</button></div></form>
<p class="hint">${t.recoveryShown}</p><ol id="recovery-codes" class="codes" hidden></ol>` : ""}
<h2>${t.pushHeading}</h2>
<p>${t.pushIntro}</p>
${pushKey
    ? html`<p class="hint">${t.pushCount(subscriptions.length)}</p><div class="actions"><button type="button" data-push="enable">${t.pushEnable}</button><button type="button" data-push="disable">${t.pushDisable}</button></div>`
    : html`<p class="hint">${t.pushUnavailable}</p>`}
<h2>${t.sessionsHeading}</h2>
<p class="hint">${t.sessionsCount(sessions.length)}</p>
<ul class="results">${sessions.map((item) => html`<li><span class="mono">${item.created_at.slice(0, 16).replace("T", " ")}</span> ${item.user_agent_hint}${item.id === session.sessionId ? html` <span class="badge">${t.currentSession}</span>` : ""}</li>`)}</ul>
<form method="post" action="/auth/sessions/revoke-all"><p class="hint">${t.revokeAllNote}</p><div class="actions"><button class="danger" type="submit">${t.revokeAll}</button></div></form>
<form method="post" action="/logout"><div class="actions"><button type="submit">${t.signOut}</button></div></form>`;
  return htmlPage({
    locale,
    title: t.title,
    eyebrow: t.eyebrow,
    heading: t.heading,
    intro: t.intro,
    body,
    footer: new URL(issuer).host,
    script: "passkey",
    pwa: true,
    data: pushKey ? { vapidPublicKey: pushKey } : {},
  });
}
