/**
 * Worker entry for `/mcp` (legacy catalog) and `/mcp/v2` (compact catalog).
 *
 * Both paths share one device router, one approval notifier, and the same
 * route-time bearer lookup, which `handleMcp` reuses instead of re-reading
 * D1 (#338). The router also carries the DeviceRoom completion waker (#359).
 */
import type { Env } from "./index.ts";
import { handleMcp, MCP_SYNC_WAIT_MS, parseMcpMaxTimeoutMs, type OperationRouter } from "./mcp.ts";
import { handleMcpV2 } from "./mcp-v2-handler.ts";
import { notifyApprovalRequired } from "./notification-dispatcher.ts";
import { createOperationStoreResolver } from "./operation-store.ts";
import { checkBudget } from "./quota-guard.ts";
import type { ControlPlaneStore, DeviceRecord } from "./store.ts";
import { issueTransferTerminalControl } from "./transfer-room.ts";
import { internalDoHeaders, json, sha256Hex } from "./util.ts";

type RouteResult = { status: string; detail?: unknown };
type Bind = { principal_id: string; tenant_id: string };

export type McpRouteDeps = {
  routeToDeviceRoom(
    env: Env,
    deviceId: string,
    operation: Parameters<OperationRouter["routeToDevice"]>[1],
    bind?: Bind,
    liveOnly?: boolean,
  ): Promise<RouteResult>;
  deviceConnectionStatus(env: Env, device: DeviceRecord): Promise<"online" | "offline" | "unknown">;
  originAllowed(request: Request, env: Env, issuer: string): boolean;
};

export const MCP_PATHS = new Set(["/mcp", "/mcp/v2"]);

/** Grace on top of the DO-side wait so the Worker sees the DO's own timeout. */
const WAIT_FETCH_GRACE_MS = 1_000;

/**
 * #359 dispatchAndWait: ask the DeviceRoom to hold this call until the
 * correlation's result is committed. Any failure degrades to "error", and the
 * caller falls back to its bounded store reads.
 */
export async function waitForDeviceRoomCompletion(
  env: Pick<Env, "DEVICE_ROOM" | "SESSION_SECRET">,
  deviceId: string,
  correlationId: string,
  waitMs: number,
  bind: Bind,
): Promise<string> {
  if (!env.DEVICE_ROOM || !env.SESSION_SECRET) return "error";
  const body = JSON.stringify({ correlation_id: correlationId, wait_ms: waitMs });
  const headers = await internalDoHeaders(env.SESSION_SECRET, {
    op: "wait",
    device_id: deviceId,
    principal_id: bind.principal_id,
    tenant_id: bind.tenant_id,
    correlation_id: correlationId,
    method: "POST",
    path: "/wait",
    body_sha256: await sha256Hex(body),
  });
  const stub = env.DEVICE_ROOM.get(env.DEVICE_ROOM.idFromName(deviceId));
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const response = await Promise.race<Response | null>([
      stub.fetch(new Request(`https://device-room/wait?device_id=${encodeURIComponent(deviceId)}`, { method: "POST", headers, body })),
      new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), waitMs + WAIT_FETCH_GRACE_MS);
      }),
    ]);
    if (!response || !response.ok) return "error";
    const parsed = (await response.json()) as { outcome?: unknown };
    return typeof parsed.outcome === "string" ? parsed.outcome : "error";
  } catch {
    return "error";
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export async function serveMcp(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
  store: ControlPlaneStore,
  url: URL,
  issuer: string,
  deps: McpRouteDeps,
): Promise<Response> {
  // Browser MCP clients send Origin — reject anything outside the allowlist.
  // Non-browser clients omit Origin and authenticate via bearer token instead.
  if (request.headers.get("origin") && !deps.originAllowed(request, env, issuer)) {
    return json({ error: "origin_not_allowed" }, { status: 403 });
  }
  // Bind principal/tenant from the bearer at route time (store re-checks device).
  const token = request.headers.get("authorization")?.replace(/^Bearer\s+/i, "") || "";
  const access = token ? await store.getAccess(token) : null;
  const bind = access ? { principal_id: access.principal, tenant_id: access.tenant_id } : undefined;
  const router: OperationRouter = {
    routeToDevice: (deviceId, operation) => deps.routeToDeviceRoom(env, deviceId, operation, bind),
    routeLiveToDevice: (deviceId, operation) => deps.routeToDeviceRoom(env, deviceId, operation, bind, true),
    ...(bind
      ? { waitForCompletion: (deviceId: string, correlationId: string, waitMs: number) =>
          waitForDeviceRoomCompletion(env, deviceId, correlationId, waitMs, bind) }
      : {}),
  };
  const opts = {
    issuer,
    presolvedAccess: { token, record: access },
    presenceForDevice: (device: DeviceRecord) => deps.deviceConnectionStatus(env, device),
    // #389: Web Push and owner webhooks share one waitUntil fan-out.
    onApprovalRequired: (op: Parameters<typeof notifyApprovalRequired>[3]) =>
      notifyApprovalRequired(store, env, issuer, op, (promise) => ctx.waitUntil(promise)),
    // Short fixed fast path only; command timeout remains device-side.
    waitForDeviceMs: MCP_SYNC_WAIT_MS,
    maxTimeoutMs: parseMcpMaxTimeoutMs(env.MCP_MAX_TIMEOUT_MS),
    operationStores: createOperationStoreResolver(env, store),
    budgetState: await checkBudget(store, env),
    transferTicketSecret: env.SESSION_SECRET,
    terminalizeTransferRoom: env.TRANSFER_ROOM && env.SESSION_SECRET ? async (control: {
      transfer_id: string; plan_sha256: string; epoch: number; fence: number; artifact_sha256: string;
    }) => {
      const signed = await issueTransferTerminalControl(env.SESSION_SECRET!, { v: 1, ...control });
      const stub = env.TRANSFER_ROOM!.get(env.TRANSFER_ROOM!.idFromName(control.transfer_id));
      const response = await stub.fetch(new Request("https://transfer-room/terminal", {
        method: "POST",
        headers: { "content-type": "application/json", "content-length": String(new TextEncoder().encode(signed.body).byteLength), "x-ownmesh-transfer-control": signed.signature },
        body: signed.body,
      }));
      return response.ok;
    } : undefined,
  };
  return url.pathname === "/mcp/v2"
    ? handleMcpV2(request, store, url, router, opts)
    : handleMcp(request, store, url, router, opts);
}
