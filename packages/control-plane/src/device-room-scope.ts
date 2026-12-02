/**
 * Exact-match operation classification for DeviceRoom (#318).
 *
 * The client WebSocket path (`role=client` `operation.request`) is not the
 * MCP path: it never runs policy pre-checks, approvals, idempotency, or the
 * server-side E3 action binding. It is therefore restricted to read-only
 * actions, classified by an exact `(action → capability, scope)` table. Unknown
 * actions fail closed, and side-effect actions are refused because only the
 * `/mcp` path may mint the `authorization.bound_action` / `payload_hash` pair
 * that ownmeshd verifies before side effects.
 */
import { sanitizeMcpArgs } from "./mcp.ts";
import { requireScope } from "./util.ts";

export const OPERATION_CONTRACT = "ownmesh.operation/1.0";

type Scope = "ownmesh.read" | "ownmesh.write" | "ownmesh.exec" | "ownmesh.session";

type ActionSpec = {
  capability: string;
  scope: Scope;
  /** True when the action can change device state (needs an E3 binding). */
  sideEffect: boolean;
  /** MCP tool whose inputSchema is the argument allowlist. */
  tool: string;
  /**
   * How the action is E4 custody-checked (mirrors `WORKSPACE_SCOPED_TOOL_NAMES`
   * in mcp.ts): `workspace_id` names the workspace, `id` names the inspected
   * workspace record (workspace.show). Absent → not workspace-scoped.
   */
  workspaceKey?: "workspace_id" | "id";
};

function spec(
  capability: string,
  scope: Scope,
  sideEffect: boolean,
  tool: string,
  workspaceKey?: ActionSpec["workspaceKey"],
): ActionSpec {
  return { capability, scope, sideEffect, tool, ...(workspaceKey ? { workspaceKey } : {}) };
}

/** Every action a DeviceRoom client frame may name. Anything else is denied. */
export const DEVICE_ACTIONS: Readonly<Record<string, ActionSpec>> = {
  "fs.list": spec("filesystem.read", "ownmesh.read", false, "ownmesh_fs_list", "workspace_id"),
  "fs.stat": spec("filesystem.read", "ownmesh.read", false, "ownmesh_fs_stat", "workspace_id"),
  "fs.read": spec("filesystem.read", "ownmesh.read", false, "ownmesh_fs_read", "workspace_id"),
  "fs.write": spec("filesystem.write", "ownmesh.write", true, "ownmesh_fs_write", "workspace_id"),
  "fs.delete": spec("filesystem.write", "ownmesh.write", true, "ownmesh_fs_delete", "workspace_id"),
  "fs.patch": spec("filesystem.write", "ownmesh.write", true, "ownmesh_fs_patch", "workspace_id"),
  "system.diagnose": spec("system.diagnose", "ownmesh.read", false, "ownmesh_system_diagnose", "workspace_id"),
  "git.status": spec("git.status", "ownmesh.read", false, "ownmesh_git_status", "workspace_id"),
  "git.diff": spec("git.diff", "ownmesh.read", false, "ownmesh_git_diff", "workspace_id"),
  "workspace.list": spec("workspace.list", "ownmesh.read", false, "ownmesh_workspace_list"),
  "workspace.show": spec("workspace.list", "ownmesh.read", false, "ownmesh_workspace_show", "id"),
  "workspace.add": spec("workspace.add", "ownmesh.write", true, "ownmesh_workspace_add"),
  "workspace.update": spec("workspace.update", "ownmesh.write", true, "ownmesh_workspace_update"),
  "workspace.remove": spec("workspace.remove", "ownmesh.write", true, "ownmesh_workspace_remove"),
  "command.run": spec("command.run", "ownmesh.exec", true, "ownmesh_command_run", "workspace_id"),
  "command.shell": spec("command.run", "ownmesh.exec", true, "ownmesh_command_shell", "workspace_id"),
  cancel: spec("operation.cancel", "ownmesh.exec", true, "ownmesh_cancel_operation"),
  "session.list": spec("session.list", "ownmesh.session", false, "ownmesh_session_list"),
  "session.show": spec("session.show", "ownmesh.session", false, "ownmesh_session_show"),
  "session.replay": spec("session.replay", "ownmesh.session", false, "ownmesh_session_replay"),
  "session.open": spec("session.open", "ownmesh.session", true, "ownmesh_session_open"),
  "session.write": spec("session.write", "ownmesh.session", true, "ownmesh_session_write"),
  "session.close": spec("session.close", "ownmesh.session", true, "ownmesh_session_close"),
  "session.terminate": spec("session.terminate", "ownmesh.session", true, "ownmesh_session_terminate"),
};

/** Legacy flat `op` names (MCP tool names and their aliases) → action. */
const LEGACY_OPS: Readonly<Record<string, string>> = {
  ownmesh_list_files: "fs.list",
  ownmesh_read_file: "fs.read",
  ownmesh_write_file: "fs.write",
  ownmesh_delete_file: "fs.delete",
  ownmesh_run_command: "command.run",
  ownmesh_run_shell: "command.shell",
  ownmesh_open_session: "session.open",
  ...Object.fromEntries(Object.entries(DEVICE_ACTIONS).map(([action, s]) => [s.tool, action])),
};

/** Legacy flat op → device action; unknown ops pass through unchanged. */
export function legacyAction(op: string): string {
  if (Object.hasOwn(LEGACY_OPS, op)) return LEGACY_OPS[op]!;
  if (op === "approval.decision") return op;
  return op || "unknown";
}

/** Capability for a server-built (inject) legacy payload. */
export function legacyCapability(op: string, payload: Record<string, unknown>): string {
  if (typeof payload.capability === "string" && payload.capability.trim() !== "") {
    return payload.capability;
  }
  const action = legacyAction(op);
  return Object.hasOwn(DEVICE_ACTIONS, action) ? DEVICE_ACTIONS[action]!.capability : action;
}

export type ClientOperationRejection = {
  ok: false;
  /** Stable router error (HandleMessageResult.error). */
  error:
    | "unknown_action"
    | "capability_mismatch"
    | "insufficient_scope"
    | "action_binding_required"
    | "invalid_workspace_id";
  code: string;
  message: string;
};

export type ClientOperation = {
  ok: true;
  action: string;
  capability: string;
  /** Canonical MCP tool name for the read-only client operation. */
  tool: string;
  /** ownmesh.operation/1.0 payload with every client authority field removed. */
  payload: Record<string, unknown>;
  /**
   * Workspace the DeviceRoom must custody-check (E4) before dispatch. `visible`
   * mirrors the /mcp gate for workspace.show; everything else must be operable.
   */
  workspace?: ClientWorkspaceGate;
};

export type ClientWorkspaceGate = { id: string; gate: "visible" | "operable" };

function reject(
  error: ClientOperationRejection["error"],
  code: string,
  message: string,
): ClientOperationRejection {
  return { ok: false, error, code, message };
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

/**
 * Normalize and authorize one `role=client` operation.request payload.
 * The returned payload is rebuilt from an allowlist; nothing the client sent
 * outside the tool's argument schema reaches the Agent.
 */
export function buildClientOperation(
  raw: Record<string, unknown>,
  operationId: string,
  tokenScope: string,
): ClientOperation | ClientOperationRejection {
  const contract = raw.operation_contract === OPERATION_CONTRACT;
  const rawArgs = contract ? asRecord(raw.arguments) : raw;
  const named = contract ? rawArgs.action : rawArgs.op ?? raw.capability;
  const action = typeof named === "string" ? legacyAction(named) : "";
  const actionSpec = Object.hasOwn(DEVICE_ACTIONS, action) ? DEVICE_ACTIONS[action]! : null;
  if (!actionSpec) {
    return reject("unknown_action", "OWNMESH_E_UNKNOWN_ACTION", "operation action is not routable");
  }
  const claimed = raw.capability;
  if (contract && claimed !== undefined && claimed !== actionSpec.capability) {
    return reject("capability_mismatch", "OWNMESH_E_BAD_ENVELOPE", "capability does not match action");
  }
  if (!requireScope(tokenScope, actionSpec.scope)) {
    return reject("insufficient_scope", "OWNMESH_E_INSUFFICIENT_SCOPE", `requires ${actionSpec.scope}`);
  }
  if (actionSpec.sideEffect) {
    return reject(
      "action_binding_required",
      "OWNMESH_E_ACTION_BINDING_REQUIRED",
      "side-effect operations must be requested through /mcp",
    );
  }
  // E4: a workspace-scoped read must name its workspace explicitly. The client
  // socket has no Full Access (`workspace_id: null`) path, so an omitted id
  // fails closed instead of skipping the DeviceRoom custody gate.
  const workspaceRaw = actionSpec.workspaceKey === "id"
    ? rawArgs.id
    : contract ? raw.workspace_id : rawArgs.workspace_id;
  if (workspaceRaw !== undefined && (typeof workspaceRaw !== "string" || workspaceRaw.trim() === "")) {
    return reject("invalid_workspace_id", "OWNMESH_E_WORKSPACE_ID_INVALID", "workspace_id must be a non-empty string");
  }
  const workspaceId = typeof workspaceRaw === "string" ? workspaceRaw.trim() : undefined;
  if (actionSpec.workspaceKey && workspaceId === undefined) {
    return reject("invalid_workspace_id", "OWNMESH_E_WORKSPACE_ID_REQUIRED", `${actionSpec.workspaceKey} is required`);
  }
  // The payload is rebuilt from scratch and arguments pass the tool's schema
  // allowlist, so client E3 authority (authorization, payload_hash, policy
  // keys) can never be forwarded.
  const argsInput: Record<string, unknown> = { ...rawArgs };
  for (const key of ["op", "action", "tool", "operation_id", "idempotency_key", "workspace_id", "device_id", "async"]) {
    delete argsInput[key];
  }
  const payload: Record<string, unknown> = {
    operation_contract: OPERATION_CONTRACT,
    operation_id: operationId,
    capability: actionSpec.capability,
    idempotency_key: operationId,
    arguments: {
      action,
      ...sanitizeMcpArgs(argsInput, actionSpec.tool),
      ...(actionSpec.workspaceKey === "id" ? { id: workspaceId } : {}),
    },
  };
  if (workspaceId !== undefined && actionSpec.workspaceKey !== "id") payload.workspace_id = workspaceId;
  return {
    ok: true,
    action,
    capability: actionSpec.capability,
    tool: actionSpec.tool,
    payload,
    ...(workspaceId !== undefined
      ? { workspace: { id: workspaceId, gate: actionSpec.workspaceKey === "id" ? "visible" : "operable" } }
      : {}),
  };
}
