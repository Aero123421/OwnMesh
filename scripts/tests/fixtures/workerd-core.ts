// Wrangler dev entrypoint for loopback-only runtime coverage. Public paths
// always go through the deployed Worker, including both compact MCP URLs.
import worker, { __test, createStore, type Env } from "../../../packages/control-plane/src/index.ts";
import { handleMcp } from "../../../packages/control-plane/src/mcp.ts";
import { issueTransferTerminalControl } from "../../../packages/control-plane/src/transfer-room.ts";
import { bearer, MAX_REQUEST_BODY_BYTES, readRequestJsonLimited } from "../../../packages/control-plane/src/util.ts";

export {
  AuditLedgerDO, DeviceRoom, LockdownCoordinatorDO, OperationRoom, TransferRoom,
} from "../../../packages/control-plane/src/index.ts";

const CORE_TOOLS = new Set([
  "ownmesh_review_start", "ownmesh_session_replay", "ownmesh_session_release",
  "ownmesh_transfer_send", "ownmesh_transfer_get",
]);

export default {
  ...worker,
  async fetch(request: Request, env: Env & { LOOPBACK_CORE_KEY?: string }, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== "/_loopback/core") return worker.fetch(request, env, ctx);
    const { OAUTH_ISSUER: issuer, LOOPBACK_CORE_KEY: key, SESSION_SECRET: secret, TRANSFER_ROOM: room } = env;
    if (request.method !== "POST" || url.hostname !== "127.0.0.1" || issuer !== url.origin ||
        !key || request.headers.get("x-loopback-core-key") !== key || !secret) {
      return new Response(null, { status: 404 });
    }

    const payload = await readRequestJsonLimited<{ method?: unknown; params?: { name?: unknown } }>(
      request.clone(), MAX_REQUEST_BODY_BYTES,
    );
    const name = payload.params?.name;
    if (payload.method !== "tools/call" || typeof name !== "string" || !CORE_TOOLS.has(name)) {
      return new Response(null, { status: 404 });
    }

    const store = createStore(env);
    const token = bearer(request) ?? "";
    const access = token ? await store.getAccess(token) : null;
    const bind = access ? { principal_id: access.principal, tenant_id: access.tenant_id } : undefined;
    const inner = new URL("/mcp", issuer);
    return handleMcp(new Request(inner, request), store, inner, {
      routeToDevice: (deviceId, operation) => __test.routeToDeviceRoom(env, deviceId, operation, bind),
      routeLiveToDevice: (deviceId, operation) => __test.routeToDeviceRoom(env, deviceId, operation, bind, true),
    }, {
      issuer,
      presolvedAccess: { token, record: access },
      transferTicketSecret: secret,
      terminalizeTransferRoom: room ? async (control) => {
        const signed = await issueTransferTerminalControl(secret, { v: 1, ...control });
        const stub = room.get(room.idFromName(control.transfer_id));
        const response = await stub.fetch(new Request("https://transfer-room/terminal", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "content-length": String(new TextEncoder().encode(signed.body).byteLength),
            "x-ownmesh-transfer-control": signed.signature,
          },
          body: signed.body,
        }));
        return response.ok;
      } : undefined,
    });
  },
};
