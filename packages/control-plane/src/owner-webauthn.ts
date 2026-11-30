import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type AuthenticatorTransportFuture,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { OwnerAuthChallenge, OwnerPasskeyRecord } from "./owner-store.ts";
import { OWNER_ID, ownerAuthConfigured, sameOriginBrowserPost, setCookie, cookieValue, type OwnerAuthEnv } from "./owner-session.ts";
import type { ControlPlaneStore } from "./store.ts";
import { BodyTooLargeError, json, nowIso, readRequestJsonLimited } from "./util.ts";

/** WebAuthn ceremony plumbing shared by sign-in, passkey management, and recovery. */

export const PASSKEY_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const CHALLENGE_COOKIE = "__Host-ownmesh_passkey";
const MAX_PASSKEY_BODY_BYTES = 64 * 1024;
const ALGORITHMS = [-7, -257];
const TRANSPORTS = new Set<string>(["ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb"]);
const LABEL_FORBIDDEN = /[\u0000-\u001F\u007F-\u009F؜᠎​-‏‪-‮⁠-⁤⁦-⁩﻿￹-￻\u{E0000}-\u{E007F}]/u;

/** The configured RP ID when it is the issuer host or a parent domain of it; else the host. */
export function ownerRpId(env: OwnerAuthEnv, issuer: string): string {
  const host = new URL(issuer).hostname;
  const configured = (env.WEBAUTHN_RP_ID || "").trim().toLowerCase();
  if (configured && configured.includes(".") && (host === configured || host.endsWith(`.${configured}`))) {
    return configured;
  }
  return host;
}

export function passkeyError(error: string, status: number): Response {
  return json({ error }, { status, noStore: true });
}

/** Configured, same-origin, bounded JSON body; otherwise the error response to return. */
export async function passkeyRequest(
  request: Request,
  env: OwnerAuthEnv,
  issuer: string,
): Promise<Record<string, unknown> | Response> {
  if (!ownerAuthConfigured(env)) return passkeyError("owner_auth_unavailable", 503);
  if (!sameOriginBrowserPost(request, issuer)) return passkeyError("origin_not_allowed", 403);
  if (!(request.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) {
    return passkeyError("invalid_request", 400);
  }
  try {
    const value = await readRequestJsonLimited<unknown>(request, MAX_PASSKEY_BODY_BYTES);
    return isRecord(value) ? value : passkeyError("invalid_request", 400);
  } catch (error) {
    return passkeyError(error instanceof BodyTooLargeError ? "request_too_large" : "invalid_request", error instanceof BodyTooLargeError ? 413 : 400);
  }
}

export function challengeResponse(data: unknown, challengeId: string, headers = new Headers()): Response {
  headers.append("set-cookie", setCookie(CHALLENGE_COOKIE, challengeId, PASSKEY_CHALLENGE_TTL_MS / 1000, "Strict"));
  return json(data, { status: 200, noStore: true, headers });
}

export function passkeyChallengeId(request: Request): string | null {
  const id = cookieValue(request, CHALLENGE_COOKIE);
  return id && /^[A-Za-z0-9_-]{8,128}$/.test(id) ? id : null;
}

export function clearPasskeyChallenge(): string {
  return setCookie(CHALLENGE_COOKIE, "", 0, "Strict");
}

export function newChallenge(
  kind: OwnerAuthChallenge["kind"],
  challenge: string,
  returnTo: string,
  extra: Partial<OwnerAuthChallenge> = {},
): OwnerAuthChallenge {
  const prefix = { register: "pkr_", authenticate: "pka_", add_passkey: "pkn_", step_up_manage: "pks_", recover_register: "pkv_" }[kind];
  return {
    id: `${prefix}${crypto.randomUUID().replace(/-/g, "")}`,
    kind,
    challenge,
    return_to: returnTo,
    expires_at: Date.now() + PASSKEY_CHALLENGE_TTL_MS,
    created_at: nowIso(),
    ...extra,
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

export function boundedText(value: unknown, max: number): string | null {
  return typeof value === "string" && value.length >= 1 && value.length <= max ? value : null;
}

function base64UrlText(value: unknown, max: number): string | null {
  const text = boundedText(value, max);
  return text && /^[A-Za-z0-9_-]+$/.test(text) ? text : null;
}

/** A display label: trimmed, at most 64 characters, no control, BiDi, or invisible characters. */
export function passkeyLabel(value: unknown, required = false): string | null {
  if (value === undefined || value === null || value === "") return required ? null : "";
  if (typeof value !== "string") return null;
  const label = value.trim();
  if (label.length > 64 || LABEL_FORBIDDEN.test(label) || (required && label.length === 0)) return null;
  return label;
}

export function parseTransports(value: unknown): AuthenticatorTransportFuture[] | undefined {
  if (!Array.isArray(value) || value.length > 8) return undefined;
  return value.filter((item): item is AuthenticatorTransportFuture => typeof item === "string" && TRANSPORTS.has(item));
}

function attachment(value: unknown): "platform" | "cross-platform" | undefined {
  return value === "platform" || value === "cross-platform" ? value : undefined;
}

export function registrationResponse(value: unknown): RegistrationResponseJSON | null {
  if (!isRecord(value) || !isRecord(value.response)) return null;
  const id = base64UrlText(value.id, 1024);
  const rawId = base64UrlText(value.rawId, 1024);
  const clientDataJSON = base64UrlText(value.response.clientDataJSON, 8192);
  const attestationObject = base64UrlText(value.response.attestationObject, 48 * 1024);
  if (!id || !rawId || !clientDataJSON || !attestationObject || value.type !== "public-key") return null;
  return {
    id,
    rawId,
    type: "public-key",
    authenticatorAttachment: attachment(value.authenticatorAttachment),
    clientExtensionResults: {},
    response: { clientDataJSON, attestationObject, transports: parseTransports(value.response.transports) },
  };
}

export function authenticationResponse(value: unknown): AuthenticationResponseJSON | null {
  if (!isRecord(value) || !isRecord(value.response)) return null;
  const id = base64UrlText(value.id, 1024);
  const rawId = base64UrlText(value.rawId, 1024);
  const clientDataJSON = base64UrlText(value.response.clientDataJSON, 8192);
  const authenticatorData = base64UrlText(value.response.authenticatorData, 8192);
  const signature = base64UrlText(value.response.signature, 8192);
  const userHandle = value.response.userHandle == null ? undefined : base64UrlText(value.response.userHandle, 1024) ?? undefined;
  if (!id || !rawId || !clientDataJSON || !authenticatorData || !signature || value.type !== "public-key") return null;
  return {
    id,
    rawId,
    type: "public-key",
    authenticatorAttachment: attachment(value.authenticatorAttachment),
    clientExtensionResults: {},
    response: { clientDataJSON, authenticatorData, signature, userHandle },
  };
}

/** Registration options that reuse the owner's user handle and exclude every registered passkey. */
export function ownerRegistrationOptions(
  env: OwnerAuthEnv,
  issuer: string,
  userId: Uint8Array<ArrayBuffer>,
  existing: OwnerPasskeyRecord[],
) {
  return generateRegistrationOptions({
    rpName: "OwnMesh",
    rpID: ownerRpId(env, issuer),
    userName: "owner",
    userDisplayName: "Owner",
    userID: userId,
    timeout: PASSKEY_CHALLENGE_TTL_MS,
    attestationType: "none",
    excludeCredentials: existing.map((passkey) => ({ id: passkey.credential_id, transports: parseTransports(passkey.transports) })),
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
    supportedAlgorithmIDs: ALGORITHMS,
  });
}

/** Verify a registration ceremony; the record is ready to store for `OWNER_ID`. */
export async function verifyOwnerRegistration(
  env: OwnerAuthEnv,
  issuer: string,
  response: RegistrationResponseJSON,
  challenge: OwnerAuthChallenge,
  label: string,
): Promise<OwnerPasskeyRecord | null> {
  if (!challenge.webauthn_user_id) return null;
  try {
    const rpId = ownerRpId(env, issuer);
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: challenge.challenge,
      expectedOrigin: new URL(issuer).origin,
      expectedRPID: rpId,
      requireUserVerification: true,
      supportedAlgorithmIDs: ALGORITHMS,
    });
    if (!verification.verified) return null;
    const info = verification.registrationInfo;
    return {
      credential_id: info.credential.id,
      principal_id: OWNER_ID,
      webauthn_user_id: challenge.webauthn_user_id,
      rp_id: rpId,
      label,
      public_key: info.credential.publicKey,
      counter: info.credential.counter,
      transports: info.credential.transports || [],
      device_type: info.credentialDeviceType,
      backed_up: info.credentialBackedUp,
      created_at: nowIso(),
    };
  } catch {
    return null;
  }
}

/** Assertion options offering only passkeys registered for the current RP ID. */
export function ownerAuthenticationOptions(env: OwnerAuthEnv, issuer: string, passkeys: OwnerPasskeyRecord[]) {
  const rpId = ownerRpId(env, issuer);
  return generateAuthenticationOptions({
    rpID: rpId,
    allowCredentials: passkeys
      .filter((passkey) => passkey.rp_id === rpId)
      .map((passkey) => ({ id: passkey.credential_id, transports: parseTransports(passkey.transports) })),
    timeout: PASSKEY_CHALLENGE_TTL_MS,
    userVerification: "required",
  });
}

/** Verify an owner assertion and advance its signature counter (compare-and-set). */
export async function verifyOwnerAssertion(
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
  response: AuthenticationResponseJSON,
  challenge: OwnerAuthChallenge,
): Promise<OwnerPasskeyRecord | "verification_failed" | "verification_conflict"> {
  const rpId = ownerRpId(env, issuer);
  const passkey = await store.owner.getPasskey(response.id);
  if (!passkey || passkey.principal_id !== OWNER_ID || passkey.rp_id !== rpId) return "verification_failed";
  try {
    const publicKey = new Uint8Array(new ArrayBuffer(passkey.public_key.byteLength));
    publicKey.set(passkey.public_key);
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: challenge.challenge,
      expectedOrigin: new URL(issuer).origin,
      expectedRPID: rpId,
      credential: { id: passkey.credential_id, publicKey, counter: passkey.counter, transports: parseTransports(passkey.transports) },
      requireUserVerification: true,
    });
    if (!verification.verified) return "verification_failed";
    const info = verification.authenticationInfo;
    const advanced = await store.owner.updatePasskeyUsage(
      passkey.credential_id,
      passkey.counter,
      info.newCounter,
      info.credentialDeviceType,
      info.credentialBackedUp,
    );
    return advanced ? passkey : "verification_conflict";
  } catch {
    return "verification_failed";
  }
}
