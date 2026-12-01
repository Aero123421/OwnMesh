import { DeviceOperationLog, type DeviceOpStorage } from "./device-op-store.ts";
import { operationRoomOpsLimit } from "./operation-store.ts";
import { boundMcpOperationRecord, type McpOperationRecord, type McpOperationTransition } from "./store.ts";
import { internalContextHeaderName, json, readRequestTextLimited, sha256Hex, verifyInternalContext } from "./util.ts";

/** Tenant key for the ops-room prune alarm. */
const MAX_PAYLOAD_BYTES = 1_000_000;
const OP_ROOM_TENANT_KEY = "dxmeta:v1:tenant";
/** Prune cadence after mutating writes (alarm coalesces; bounded work). */
const OP_ROOM_PRUNE_ALARM_DELAY_MS = 5 * 60 * 1000;

const OP_STORE_ACTIONS = new Set([
  "claim",
  "put",
  "get",
  "get_by_idempotency",
  "get_by_correlation",
  "transition",
  "update",
]);

/**
 * Tenant-sharded durable operation authority (Issue #224 plan F P2).
 *
 * One OperationRoom per tenant holds MCP operation rows, idempotency and
 * correlation indexes, and the admission counter. DeviceRoom and Worker
 * reach it over the same HMAC internal-context channel as /operation
 * (op "op_store", tenant-bound, body-pinned). Storage failures fail closed
 * with 503 and never invent operation state.
 */
export class OperationRoom {
  state: DurableObjectState;
  env: { SESSION_SECRET?: string; MCP_OPS_MAX_PER_TENANT?: string };
  private readonly ready: Promise<void>;
  private tenantId = "";

  constructor(
    state: DurableObjectState,
    env: { SESSION_SECRET?: string; MCP_OPS_MAX_PER_TENANT?: string },
  ) {
    this.state = state;
    this.env = env;
    this.ready = this.state.blockConcurrencyWhile(async () => {
      await this.loadTenant();
    });
  }

  private async loadTenant(): Promise<void> {
    this.tenantId = await this.state.storage.get<string>(OP_ROOM_TENANT_KEY) ?? "";
  }

  private storage(): DeviceOpStorage {
    const backing = this.state.storage;
    return {
      get: <T = unknown>(key: string) => backing.get<T>(key) as Promise<T | undefined>,
      put: (key: string, value: unknown) => backing.put(key, value).then(() => undefined),
      delete: (key: string) => backing.delete(key),
      list: async (prefix, limit, startAfter) => {
        const entries = await backing.list({ prefix, limit, startAfter });
        return [...entries.keys()];
      },
    };
  }

  private log(): DeviceOperationLog {
    return new DeviceOperationLog(this.storage(), operationRoomOpsLimit(this.env));
  }

  private async rememberTenant(tenantId: string): Promise<void> {
    if (this.tenantId === tenantId) return;
    if (this.tenantId) throw new Error("operation_room_tenant_mismatch");
    await this.storage().put(OP_ROOM_TENANT_KEY, tenantId);
    this.tenantId = tenantId;
  }

  private async schedulePrune(): Promise<void> {
    const storage = this.state.storage;
    const next = Date.now() + OP_ROOM_PRUNE_ALARM_DELAY_MS;
    const current = await storage.getAlarm();
    if (current === null || current > next) await storage.setAlarm(next);
  }

  async alarm(): Promise<void> {
    await this.ready;
    if (!this.tenantId) return;
    let delayMs = OP_ROOM_PRUNE_ALARM_DELAY_MS;
    try {
      const stats = await this.log().prune(this.tenantId);
      if (!stats.needsFollowup) return;
      if (stats.deleted + stats.compacted + stats.indexesReaped > 0) delayMs = 60_000;
    } catch {
      // Keep the durable cursor and retry the failed page on the next alarm.
      delayMs = 60_000;
    }
    await this.state.storage.setAlarm(Date.now() + delayMs);
  }

  async fetch(request: Request): Promise<Response> {
    await this.ready;
    const url = new URL(request.url);
    if (url.pathname !== "/op-store" || request.method !== "POST") {
      return json({ error: "not_found" }, { status: 404 });
    }
    const tenantId = url.searchParams.get("tenant_id") || "";
    if (!tenantId) return json({ error: "tenant_required" }, { status: 400 });
    const rawBody = await readRequestTextLimited(request, MAX_PAYLOAD_BYTES).catch(() => null);
    if (rawBody === null) {
      return json({ error: "payload_too_large", max_bytes: MAX_PAYLOAD_BYTES }, { status: 413 });
    }
    const bodySha256 = await sha256Hex(rawBody);
    const opCtx = await verifyInternalContext(
      this.env.SESSION_SECRET,
      request.headers.get(internalContextHeaderName()),
      {
        op: "op_store",
        device_id: "",
        method: "POST",
        path: "/op-store",
        body_sha256: bodySha256,
        replayGuard: null,
      },
    );
    if (!opCtx.ok) return json({ error: opCtx.error }, { status: opCtx.status });
    if (opCtx.claims.tenant_id !== tenantId) {
      return json({ error: "binding_mismatch" }, { status: 403 });
    }
    let body: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(rawBody);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return json({ error: "bad_json" }, { status: 400 });
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return json({ error: "bad_json" }, { status: 400 });
    }
    if (typeof body.action !== "string" || !OP_STORE_ACTIONS.has(body.action)) {
      return json({ error: "unknown_action" }, { status: 400 });
    }
    try {
      await this.rememberTenant(tenantId);
      const log = this.log();
      switch (body.action) {
        case "claim":
        case "put": {
          const op = readOpRecord(body.op, tenantId);
          if (!op) return json({ error: "invalid_operation" }, { status: 400 });
          await this.schedulePrune();
          if (body.action === "claim") {
            const claimed = await log.claim(op);
            return json({ outcome: claimed.outcome, op: claimed.op });
          }
          await log.put(op);
          return json({});
        }
        case "get": {
          if (typeof body.operation_id !== "string" || !body.operation_id) {
            return json({ error: "operation_id_required" }, { status: 400 });
          }
          return json({ op: await log.get(body.operation_id, tenantId) });
        }
        case "get_by_idempotency": {
          if (
            typeof body.principal_id !== "string" ||
            typeof body.device_id !== "string" ||
            typeof body.idempotency_key !== "string" ||
            !body.idempotency_key
          ) {
            return json({ error: "idempotency_required" }, { status: 400 });
          }
          return json({
            op: await log.getByIdempotency({
              principalId: body.principal_id,
              tenantId,
              deviceId: body.device_id,
              idempotencyKey: body.idempotency_key,
            }),
          });
        }
        case "get_by_correlation": {
          if (typeof body.correlation_id !== "string" || !body.correlation_id) {
            return json({ error: "correlation_required" }, { status: 400 });
          }
          return json({ op: await log.getByCorrelation(body.correlation_id, tenantId) });
        }
        case "transition": {
          if (typeof body.operation_id !== "string" || !body.operation_id) {
            return json({ error: "operation_id_required" }, { status: 400 });
          }
          const transition = readTransition(body.transition);
          if (!transition) return json({ error: "invalid_transition" }, { status: 400 });
          const from = readStatuses(body.from_statuses);
          if (from === null) return json({ error: "invalid_from_statuses" }, { status: 400 });
          return json({ op: await log.transition(body.operation_id, tenantId, transition, from) });
        }
        case "update": {
          if (typeof body.operation_id !== "string" || !body.operation_id) {
            return json({ error: "operation_id_required" }, { status: 400 });
          }
          if (!isRecord(body.patch)) return json({ error: "invalid_patch" }, { status: 400 });
          const from = readStatuses(body.from_statuses);
          if (from === null) return json({ error: "invalid_from_statuses" }, { status: 400 });
          const expected = body.expected_data === null || body.expected_data === undefined
            ? undefined
            : isRecord(body.expected_data)
              ? (body.expected_data as Record<string, unknown>)
              : null;
          if (expected === null) return json({ error: "invalid_expected_data" }, { status: 400 });
          return json({
            op: await log.update(
              body.operation_id,
              tenantId,
              body.patch as Partial<McpOperationRecord>,
              from,
              expected,
            ),
          });
        }
        default:
          return json({ error: "unknown_action" }, { status: 400 });
      }
    } catch (error) {
      // Internal channel: ids are safe to echo, never tokens or payloads.
      const message = error instanceof Error ? error.message : String(error);
      if (message.startsWith("mcp_operation_quota_exceeded")) {
        return json({ error: message }, { status: 429 });
      }
      if (
        message.startsWith("mcp_operation_exists") ||
        message.startsWith("mcp_operation_idempotency_exists")
      ) {
        return json({ error: message }, { status: 409 });
      }
      return json({ error: "storage_unavailable" }, { status: 503 });
    }
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

/** Validate an inbound op record without trusting client content. */
function readOpRecord(value: unknown, tenantId: string): McpOperationRecord | null {
  if (!isRecord(value)) return null;
  if (typeof value.operation_id !== "string" || !value.operation_id) return null;
  if (value.tenant_id !== tenantId) return null;
  if (typeof value.principal_id !== "string" || !value.principal_id) return null;
  if (typeof value.tool !== "string" || !value.tool) return null;
  if (typeof value.status !== "string" || !value.status) return null;
  try {
    return boundMcpOperationRecord(value as unknown as McpOperationRecord);
  } catch {
    return null;
  }
}

function readTransition(value: unknown): McpOperationTransition | null {
  if (!isRecord(value)) return null;
  if (typeof value.status !== "string" || !value.status) return null;
  const transition: McpOperationTransition = { status: value.status };
  if (value.summary !== undefined) {
    if (typeof value.summary !== "string") return null;
    transition.summary = value.summary;
  }
  if (value.data !== undefined) {
    if (!isRecord(value.data)) return null;
    transition.data = value.data as Record<string, unknown>;
  }
  if (value.truncated !== undefined) {
    if (typeof value.truncated !== "boolean") return null;
    transition.truncated = value.truncated;
  }
  if (value.next_cursor !== undefined) {
    if (value.next_cursor !== null && typeof value.next_cursor !== "string") return null;
    transition.next_cursor = value.next_cursor as string | null;
  }
  if (value.approval_required !== undefined) {
    if (typeof value.approval_required !== "boolean") return null;
    transition.approval_required = value.approval_required;
  }
  for (const key of ["approval_url", "approval_id", "session_id"] as const) {
    if (value[key] !== undefined) {
      if (value[key] !== null && typeof value[key] !== "string") return null;
      (transition as Record<string, unknown>)[key] = value[key];
    }
  }
  if (value.warnings !== undefined) {
    if (!Array.isArray(value.warnings) || !value.warnings.every((w) => typeof w === "string")) {
      return null;
    }
    transition.warnings = [...(value.warnings as string[])];
  }
  if (value.updated_at !== undefined) {
    if (typeof value.updated_at !== "string") return null;
    transition.updated_at = value.updated_at;
  }
  return transition;
}

function readStatuses(value: unknown): string[] | undefined | null {
  if (value === undefined || value === null) return undefined;
  if (!Array.isArray(value) || !value.every((s) => typeof s === "string")) return null;
  return [...(value as string[])];
}
