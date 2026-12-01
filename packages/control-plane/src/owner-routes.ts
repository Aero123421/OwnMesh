import {
  handleOwnerLogin,
  handleOwnerLogout,
  handleOwnerPasskeyOptions,
  handleOwnerPasskeyRegistrationOptions,
  handleOwnerPasskeyRegistrationVerify,
  handleOwnerPasskeyVerify,
} from "./owner-auth.ts";
import { handlePasskeySettings, isPasskeyManagementPath, routePasskeyManagement } from "./owner-passkey-manage.ts";
import { recoverPage, isRecoveryPath, routeRecovery } from "./owner-recovery.ts";
import type { OwnerAuthEnv } from "./owner-session.ts";
import { handleNotificationTargets, isNotificationTargetPath } from "./notification-routes.ts";
import { handlePushSubscription } from "./pwa.ts";
import type { ControlPlaneStore } from "./store.ts";
import type { PushEnv } from "./web-push.ts";

type OwnerRouteEnv = OwnerAuthEnv & PushEnv;
type Handler = (request: Request, store: ControlPlaneStore, env: OwnerRouteEnv, issuer: string) => Promise<Response> | Response;

const POST_ROUTES: Record<string, Handler> = {
  "/auth/passkey/register/options": (request, store, env, issuer) => handleOwnerPasskeyRegistrationOptions(request, store, issuer, env),
  "/auth/passkey/register/verify": (request, store, env, issuer) => handleOwnerPasskeyRegistrationVerify(request, store, issuer, env),
  "/auth/passkey/options": (request, store, env, issuer) => handleOwnerPasskeyOptions(request, store, issuer, env),
  "/auth/passkey/verify": (request, store, env, issuer) => handleOwnerPasskeyVerify(request, store, issuer, env),
  "/settings/push/subscribe": (request, store, env, issuer) => handlePushSubscription(request, store, env, issuer, "subscribe"),
  "/settings/push/unsubscribe": (request, store, env, issuer) => handlePushSubscription(request, store, env, issuer, "unsubscribe"),
};

const GET_ROUTES: Record<string, Handler> = {
  "/recover": (request, _store, _env, issuer) => recoverPage(request, issuer),
  "/settings/passkeys": handlePasskeySettings,
};

export function isOwnerPath(path: string): boolean {
  return path === "/login" || path === "/logout" || Object.hasOwn(POST_ROUTES, path) ||
    Object.hasOwn(GET_ROUTES, path) || isNotificationTargetPath(path) ||
    isPasskeyManagementPath(path) || isRecoveryPath(path);
}

/** Built-in owner sign-in, settings, recovery, push, and webhook routes; null for any other path. */
export function routeOwner(
  request: Request,
  store: ControlPlaneStore,
  env: OwnerRouteEnv,
  issuer: string,
): Promise<Response> | Response | null {
  const path = new URL(request.url).pathname;
  if (path === "/login") return handleOwnerLogin(request, store, issuer, env);
  if (path === "/logout") return handleOwnerLogout(request, store, env, issuer);
  if (isNotificationTargetPath(path)) return handleNotificationTargets(request, store, env, issuer);
  const table = request.method === "POST" ? POST_ROUTES : request.method === "GET" ? GET_ROUTES : {};
  const handler = Object.hasOwn(table, path) ? table[path] : undefined;
  if (handler) return handler(request, store, env, issuer);
  return routePasskeyManagement(request, store, env, issuer) ?? routeRecovery(request, store, env, issuer);
}
