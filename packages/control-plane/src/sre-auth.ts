/**
 * Authentication for SRE/DR admin endpoints (#374, #375).
 *
 * Two authorities, never mixed:
 * - the owner's browser session (D1-backed `owner_sessions` row) — and, for
 *   destructive actions, a fresh passkey step-up (the 5-minute manage
 *   presence bound to that session), plus a same-origin POST;
 * - an OAuth bearer carrying the opt-in `ownmesh.admin` scope.
 *
 * Endpoints that demand a fresh passkey specifically (global lockdown) refuse
 * bearer tokens; their D1-free path is the offline break-glass signature.
 */
import { hasManagePresence, ownerSessionFromRequest, sameOriginBrowserPost, type OwnerAuthEnv } from "./owner-session.ts";
import type { ControlPlaneStore } from "./store.ts";
import { bearer, json, requireScope } from "./util.ts";

export type AdminActor =
  | { kind: "owner"; principal_id: string; tenant_id: string; session_id: string; fresh: boolean }
  | { kind: "admin_token"; principal_id: string; tenant_id: string; fresh: false };

export type AdminAuthOptions = {
  /** State-changing request: owner sessions must also be same-origin POSTs. */
  mutating?: boolean;
  /** Owner sessions must carry a fresh passkey step-up (manage presence). */
  requireFresh?: boolean;
  /** Only the owner's fresh passkey is accepted (no bearer tokens). */
  ownerOnly?: boolean;
  /**
   * Active lockdown trigger time: every credential issued before it is being
   * revoked, so bearers are refused and owner sessions must postdate it.
   */
  notBeforeMs?: number;
};

/**
 * True only when the owner session exists and was provably opened at or after
 * `notBeforeMs`. A missing row or an unparseable `created_at` fails closed.
 */
export async function sessionPostdates(store: ControlPlaneStore, sessionId: string, notBeforeMs: number): Promise<boolean> {
  const record = await store.owner.getSession(sessionId, Date.now());
  if (!record) return false;
  const createdMs = Date.parse(record.created_at);
  return Number.isFinite(createdMs) && createdMs >= notBeforeMs;
}

export async function authenticateAdmin(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerAuthEnv,
  issuer: string,
  opts: AdminAuthOptions = {},
): Promise<AdminActor | Response> {
  const token = bearer(request);
  if (token) {
    if (opts.notBeforeMs !== undefined) return json({ error: "lockdown_active", next_action: "sign_in_with_passkey" }, { status: 403, noStore: true });
    if (opts.ownerOnly) return json({ error: "owner_fresh_passkey_required" }, { status: 403, noStore: true });
    const access = await store.getAccess(token);
    if (!access) return json({ error: "invalid_token" }, { status: 401, noStore: true });
    if (!requireScope(access.scope, "ownmesh.admin")) {
      return json({ error: "insufficient_scope", required_scope: "ownmesh.admin" }, { status: 403, noStore: true });
    }
    return { kind: "admin_token", principal_id: access.principal, tenant_id: access.tenant_id, fresh: false };
  }
  const session = await ownerSessionFromRequest(request, store, env, issuer);
  if (!session) return json({ error: "unauthorized" }, { status: 401, noStore: true });
  if (opts.notBeforeMs !== undefined) {
    if (!(await sessionPostdates(store, session.sessionId, opts.notBeforeMs))) {
      return json({ error: "session_predates_lockdown", next_action: "sign_in_again_with_passkey" }, { status: 403, noStore: true });
    }
  }
  if (opts.mutating && !sameOriginBrowserPost(request, issuer)) {
    return json({ error: "origin_not_allowed" }, { status: 403, noStore: true });
  }
  const fresh = await hasManagePresence(request, env, issuer, session);
  if ((opts.requireFresh || opts.ownerOnly) && !fresh) {
    return json(
      { error: "fresh_passkey_required", next_action: "reauthenticate_with_passkey" },
      { status: 403, noStore: true },
    );
  }
  return {
    kind: "owner",
    principal_id: session.principal.id,
    tenant_id: session.principal.tenant_id,
    session_id: session.sessionId,
    fresh,
  };
}
