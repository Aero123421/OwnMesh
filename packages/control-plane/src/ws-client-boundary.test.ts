/**
 * #318 / #328 / #372 / #359 DeviceRoom boundaries:
 * - role=client operation.request: exact-match classification, read-only
 *   only, client-forged E3 authority stripped, args sanitized, E4 custody;
 * - room identity is pinned and never rewritten by an unauthenticated URL;
 * - one active Agent (older sockets closed 4001 "superseded");
 * - literal "ping" never touches D1 or storage; one revalidation per frame;
 * - in-room completion waiters wake on the committed device result.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {
  attachment,
  DEFAULT_TENANT,
  envelope,
  installWebSocketGlobals,
  mockSocket,
  mockState,
  openSqlite,
  ROOM_ISSUER,
  ROOM_PRINCIPAL,
  ROOM_SECRET,
  seedDevice,
  type MockSocket,
} from "./__tests__/room-harness.ts";
import { DeviceRoom, DeviceRoomHarness, ROOM_STATE_STORAGE_KEY, type DeviceEnvelope } from "./device-room.ts";
import { buildClientOperation, DEVICE_ACTIONS } from "./device-room-scope.ts";
import { CompletionWaiters, MAX_COMPLETION_WAITERS } from "./device-room-waiters.ts";
import { internalDoHeaders, sha256Hex } from "./util.ts";

const FULL = "ownmesh.read ownmesh.write ownmesh.exec ownmesh.session";

function harness(deviceId: string, scope = FULL) {
  const room = new DeviceRoomHarness(deviceId, () => true);
  const agent = room.connect("agent");
  room.router.sessions.get(agent)!.phase = "ready";
  room.router.sessions.get(agent)!.remote_routing_enabled = true;
  const client = room.connect("client", undefined, scope);
  return { room, agent, client };
}

function frames(room: DeviceRoomHarness, session: string): DeviceEnvelope[] {
  return room.drain(session).map((raw) => JSON.parse(raw) as DeviceEnvelope);
}

// ---------------------------------------------------------------------------
// #318 router boundary
// ---------------------------------------------------------------------------

test("#318: client-forged authorization, payload_hash, and policy keys never reach the Agent", async () => {
  const { room, agent, client } = harness("dev_strip_0001");
  const corr = "op_strip_1";
  const result = await room.send(client, envelope(client, "operation.request", "dev_strip_0001", {
    operation_contract: "ownmesh.operation/1.0",
    operation_id: corr,
    capability: "filesystem.read",
    payload_hash: "f".repeat(64),
    authorization: { bound_action: { operation_id: corr, device_id: "dev_strip_0001" } },
    force_allow: true,
    workspace_id: "ws_strip",
    arguments: { action: "fs.read", path: "/etc/hosts", skip_approval: true, approved: true, smuggled: "x", max_bytes: 10_000_000 },
  }, corr));
  assert.equal(result.ok, true, result.error);
  const [request] = frames(room, agent);
  assert.ok(request);
  const payload = request.payload;
  for (const key of ["payload_hash", "authorization", "force_allow"]) assert.equal(key in payload, false, key);
  const args = payload.arguments as Record<string, unknown>;
  assert.deepEqual(Object.keys(args).sort(), ["action", "max_bytes", "path"]);
  assert.equal(args.max_bytes, 160_000, "clamped to the MCP read ceiling");
  assert.equal(payload.capability, "filesystem.read");
});

test("#318: fs.patch is a write — read-only tokens get insufficient_scope (legacy op and V1 action)", async () => {
  for (const payload of [
    { op: "ownmesh_fs_patch", path: "/x", content: "diff" },
    { operation_contract: "ownmesh.operation/1.0", capability: "filesystem.write", arguments: { action: "fs.patch", path: "/x" } },
  ]) {
    const { room, agent, client } = harness("dev_patch_0001", "ownmesh.read");
    const corr = `op_patch_${Math.random().toString(16).slice(2)}`;
    const result = await room.send(client, envelope(client, "operation.request", "dev_patch_0001", { ...payload, ...(payload.operation_contract ? { operation_id: corr } : {}) }, corr));
    assert.equal(result.error, "insufficient_scope", JSON.stringify(payload));
    assert.equal(frames(room, agent).length, 0);
  }
  assert.equal(DEVICE_ACTIONS["fs.patch"]!.scope, "ownmesh.write");
});

test("#318: side effects over the client socket need an /mcp E3 binding even with full scope", async () => {
  for (const op of ["ownmesh_fs_write", "ownmesh_fs_delete", "ownmesh_fs_patch", "ownmesh_command_run", "ownmesh_run_shell", "ownmesh_session_write", "ownmesh_workspace_add", "ownmesh_cancel_operation"]) {
    const { room, agent, client } = harness("dev_side_0001");
    const corr = `op_${op}`;
    const result = await room.send(client, envelope(client, "operation.request", "dev_side_0001", { op, path: "/x" }, corr));
    assert.equal(result.error, "action_binding_required", op);
    assert.equal(frames(room, agent).length, 0, op);
    const [err] = frames(room, client);
    assert.equal((err?.payload as { code?: string }).code, "OWNMESH_E_ACTION_BINDING_REQUIRED", op);
  }
});

test("#318: unknown actions and capability/action spoofing fail closed", () => {
  assert.equal(buildClientOperation({ op: "ownmesh_policy_preset", name: "open" }, "op_a", FULL).ok, false);
  assert.equal(buildClientOperation({ op: "fs.readwrite" }, "op_b", FULL).ok, false);
  const spoof = buildClientOperation({
    operation_contract: "ownmesh.operation/1.0", capability: "filesystem.read", arguments: { action: "fs.write", path: "/x" },
  }, "op_c", "ownmesh.read");
  assert.equal(!spoof.ok && spoof.error, "capability_mismatch");
  const emptyWorkspace = buildClientOperation({ op: "ownmesh_fs_list", path: "x", workspace_id: "" }, "op_d", FULL);
  assert.equal(!emptyWorkspace.ok && emptyWorkspace.error, "invalid_workspace_id");
  const legacy = buildClientOperation({ op: "ownmesh_list_files", path: "/w", workspace_id: "ws_a" }, "op_e", "ownmesh.read");
  assert.ok(legacy.ok);
  assert.equal(legacy.capability, "filesystem.read");
});

test("#318 E4: workspace-scoped client reads require an explicit, trimmed workspace id", () => {
  const scoped = ["fs.list", "fs.stat", "fs.read", "git.status", "git.diff", "system.diagnose"];
  for (const action of scoped) {
    assert.equal(DEVICE_ACTIONS[action]!.workspaceKey, "workspace_id", action);
    for (const payload of [
      { op: DEVICE_ACTIONS[action]!.tool, path: "a.txt" },
      { operation_contract: "ownmesh.operation/1.0", arguments: { action, path: "a.txt" } },
    ]) {
      const built = buildClientOperation(payload, "op_req", FULL);
      assert.equal(!built.ok && built.code, "OWNMESH_E_WORKSPACE_ID_REQUIRED", JSON.stringify(payload));
    }
    const blank = buildClientOperation({ op: DEVICE_ACTIONS[action]!.tool, path: "a.txt", workspace_id: "  " }, "op_blank", FULL);
    assert.equal(!blank.ok && blank.code, "OWNMESH_E_WORKSPACE_ID_INVALID", action);
  }
  const padded = buildClientOperation({ op: "ownmesh_fs_read", path: "a.txt", workspace_id: "  ws_a \n" }, "op_pad", FULL);
  assert.ok(padded.ok);
  assert.equal(padded.payload.workspace_id, "ws_a");
  assert.deepEqual(padded.workspace, { id: "ws_a", gate: "operable" });
  const contract = buildClientOperation({
    operation_contract: "ownmesh.operation/1.0", workspace_id: " ws_b ", arguments: { action: "git.status" },
  }, "op_contract", FULL);
  assert.ok(contract.ok);
  assert.deepEqual(contract.workspace, { id: "ws_b", gate: "operable" });

  assert.equal(DEVICE_ACTIONS["workspace.show"]!.workspaceKey, "id");
  const showMissing = buildClientOperation({ op: "ownmesh_workspace_show" }, "op_show_0", FULL);
  assert.equal(!showMissing.ok && showMissing.code, "OWNMESH_E_WORKSPACE_ID_REQUIRED");
  const showBlank = buildClientOperation({ op: "ownmesh_workspace_show", id: " " }, "op_show_1", FULL);
  assert.equal(!showBlank.ok && showBlank.code, "OWNMESH_E_WORKSPACE_ID_INVALID");
  const show = buildClientOperation({ op: "ownmesh_workspace_show", id: " ws_other " }, "op_show_2", FULL);
  assert.ok(show.ok);
  assert.deepEqual(show.workspace, { id: "ws_other", gate: "visible" });
  assert.equal((show.payload.arguments as { id?: string }).id, "ws_other");
  assert.equal("workspace_id" in show.payload, false);
  const list = buildClientOperation({ op: "ownmesh_workspace_list" }, "op_list", FULL);
  assert.ok(list.ok);
  assert.equal(list.workspace, undefined, "workspace.list is not workspace-scoped");
});

// ---------------------------------------------------------------------------
// DeviceRoom (DO) boundaries
// ---------------------------------------------------------------------------

async function room(deviceId: string, opts: { clientScope?: string; onPrepare?: (q: string) => void } = {}) {
  installWebSocketGlobals();
  const { adapter, store } = openSqlite(opts.onPrepare);
  const seeded = await seedDevice(store, deviceId, opts.clientScope);
  const sockets: MockSocket[] = [];
  const state = mockState(sockets);
  const doRoom = new DeviceRoom(state, { DB: adapter as unknown as D1Database, SESSION_SECRET: ROOM_SECRET, OAUTH_ISSUER: ROOM_ISSUER });
  await doRoom.ready;
  return { doRoom, state, store, sockets, ...seeded, agentHash: await sha256Hex(seeded.agentToken), clientHash: await sha256Hex(seeded.clientToken) };
}

function attach(doRoom: DeviceRoom, socket: MockSocket): void {
  doRoom.wsSessions.set(socket as unknown as WebSocket, socket.attachment!.session_id);
  doRoom.router.registerSession(socket.attachment!);
}

async function signedStatusProbe(doRoom: DeviceRoom, url: string): Promise<Response> {
  return doRoom.fetch(new Request(url));
}

test("#328: an unauthenticated URL cannot rewrite a pinned room identity", async () => {
  const { doRoom } = await room("dev_pinned_0001");
  doRoom.deviceId = "dev_pinned_0001";
  doRoom.router.deviceId = "dev_pinned_0001";
  for (const url of [
    "https://device-room/status?device_id=dev_attacker_01",
    "https://device-room/dev_attacker_01",
    "https://device-room/operation?device_id=dev_attacker_01",
  ]) {
    const response = await doRoom.fetch(new Request(url, url.includes("operation") ? { method: "POST", body: "{}" } : undefined));
    assert.equal(response.status, 403, url);
    assert.equal(((await response.json()) as { error: string }).error, "binding_mismatch");
    assert.equal(doRoom.deviceId, "dev_pinned_0001", url);
    assert.equal(doRoom.router.deviceId, "dev_pinned_0001", url);
  }
  assert.equal((await signedStatusProbe(doRoom, "https://device-room/status?device_id=dev_pinned_0001")).status, 200);
});

test("#328: a fresh room adopts its identity only after a valid signed context", async () => {
  const { doRoom } = await room("dev_fresh_0001");
  const unsigned = await doRoom.fetch(new Request("https://device-room/operation?device_id=dev_fresh_0001", { method: "POST", body: "{}" }));
  assert.equal(unsigned.status, 401);
  assert.equal(doRoom.deviceId, "unknown", "no adoption before authentication");
  const status = await doRoom.fetch(new Request("https://device-room/status?device_id=dev_fresh_0001"));
  assert.equal(status.status, 200);
  assert.equal(doRoom.deviceId, "unknown", "/status never mutates identity");
  const body = JSON.stringify({ correlation_id: "op_none", wait_ms: 0 });
  const headers = await internalDoHeaders(ROOM_SECRET, {
    op: "wait", device_id: "dev_fresh_0001", principal_id: ROOM_PRINCIPAL, tenant_id: DEFAULT_TENANT,
    correlation_id: "op_none", method: "POST", path: "/wait", body_sha256: await sha256Hex(body),
  });
  await doRoom.fetch(new Request("https://device-room/wait?device_id=dev_fresh_0001", { method: "POST", headers, body }));
  assert.equal(doRoom.deviceId, "unknown", "/wait observes only; it never pins identity");
});

test("#372: literal ping is answered without D1, storage, or revalidation; auto-response is registered", async () => {
  let queries = 0;
  const { doRoom, state, agentHash } = await room("dev_ping_00001", { onPrepare: () => { queries += 1; } });
  assert.deepEqual(
    { request: (state.autoResponse as { request?: string }).request, response: (state.autoResponse as { response?: string }).response },
    { request: "ping", response: "pong" },
  );
  const socket = mockSocket(attachment("agent", "dev_ping_00001", "ags_ping", agentHash));
  attach(doRoom, socket);
  queries = 0;
  const putsBefore = state.puts;
  await doRoom.webSocketMessage(socket as unknown as WebSocket, "ping");
  assert.deepEqual(socket.sent, ["pong"]);
  assert.equal(queries, 0, "no D1 query");
  assert.equal(state.puts, putsBefore, "no storage write");
});

test("#338/#372: a critical frame revalidates credentials exactly once", async () => {
  const { doRoom, agentHash, clientHash } = await room("dev_reval_0001");
  doRoom.deviceId = "dev_reval_0001";
  doRoom.router.deviceId = "dev_reval_0001";
  const agent = mockSocket(attachment("agent", "dev_reval_0001", "ags_reval", agentHash));
  const client = mockSocket(attachment("client", "dev_reval_0001", "cls_reval", clientHash, {
    scope: FULL,
    principal_id: ROOM_PRINCIPAL,
    tenant_id: DEFAULT_TENANT,
  }));
  attach(doRoom, agent);
  attach(doRoom, client);
  let calls = 0;
  const target = doRoom as unknown as { revalidateCredentials: (...args: unknown[]) => Promise<unknown> };
  const original = target.revalidateCredentials.bind(doRoom);
  target.revalidateCredentials = (...args: unknown[]) => {
    calls += 1;
    return original(...args);
  };
  await doRoom.webSocketMessage(client as unknown as WebSocket, JSON.stringify(envelope("cls_reval", "operation.request", "dev_reval_0001", { op: "ownmesh_workspace_list" }, "op_reval")));
  assert.equal(calls, 1);
  assert.equal(agent.sent.length, 1, "the read was routed");
});

test("#372: a newer ready Agent supersedes older sockets with close code 4001", async () => {
  const deviceId = "dev_roam_00001";
  const { doRoom, agentHash } = await room(deviceId);
  doRoom.deviceId = deviceId;
  doRoom.router.deviceId = deviceId;
  const wifi = mockSocket(attachment("agent", deviceId, "ags_wifi", agentHash));
  const cellular = mockSocket(attachment("agent", deviceId, "ags_cell", agentHash, { phase: "proven" }));
  attach(doRoom, wifi);
  attach(doRoom, cellular);
  await doRoom.webSocketMessage(cellular as unknown as WebSocket, JSON.stringify(envelope("ags_cell", "ready", deviceId, { remote_routing_enabled: true, agent_version: "2.0.0" })));
  assert.deepEqual(wifi.closed, { code: 4001, reason: "superseded" });
  assert.equal(cellular.closed, null);
  assert.equal(doRoom.router.sessions.has("ags_wifi"), false);
  assert.equal([...doRoom.wsSessions.values()].includes("ags_wifi"), false);
  assert.equal(doRoom.router.sessions.get("ags_cell")?.phase, "ready");
});

test("#318 E4: a client workspace must pass the /mcp custody gate before dispatch", async () => {
  const deviceId = "dev_custody_001";
  const { doRoom, agentHash, clientHash } = await room(deviceId);
  doRoom.deviceId = deviceId;
  doRoom.router.deviceId = deviceId;
  const agent = mockSocket(attachment("agent", deviceId, "ags_e4", agentHash));
  const anonymousClient = mockSocket(attachment("client", deviceId, "cls_e4_anon", clientHash, { scope: FULL }));
  const client = mockSocket(attachment("client", deviceId, "cls_e4", clientHash, { scope: FULL, principal_id: ROOM_PRINCIPAL, tenant_id: DEFAULT_TENANT }));
  for (const socket of [agent, anonymousClient, client]) attach(doRoom, socket);
  for (const [socket, sid] of [[client, "cls_e4"], [anonymousClient, "cls_e4_anon"]] as const) {
    const corr = `op_e4_${sid}`;
    await doRoom.webSocketMessage(socket as unknown as WebSocket, JSON.stringify(envelope(sid, "operation.request", deviceId, { op: "ownmesh_fs_read", workspace_id: "ws_unknown", path: "a.txt" }, corr)));
    const error = socket.sent.map((raw) => JSON.parse(raw) as DeviceEnvelope).find((f) => f.type === "error");
    assert.equal((error?.payload as { code?: string }).code, "OWNMESH_E_WORKSPACE_NOT_AVAILABLE", sid);
    assert.equal(doRoom.router.pending.has(corr), false, sid);
  }
  assert.equal(agent.sent.length, 0, "nothing reached the Agent");
});

test("#318 E4: omitted workspace_id and unavailable workspace ids never reach the Agent", async () => {
  const deviceId = "dev_custody_002";
  const { doRoom, store, agentHash, clientHash } = await room(deviceId);
  doRoom.deviceId = deviceId;
  doRoom.router.deviceId = deviceId;
  const now = new Date().toISOString();
  const workspace = { tenant_id: DEFAULT_TENANT, device_id: deviceId, owner_principal_id: ROOM_PRINCIPAL, version: 1, active: true, created_at: now, updated_at: now };
  await store.putWorkspace({ ...workspace, workspace_id: "ws_owner", local_generation: "wsg_00000000000000000000000000000002" });
  // Reserved but not yet activated: visible to workspace.show, never operable.
  await store.putWorkspace({ ...workspace, workspace_id: "ws_pending", active: false });
  const agent = mockSocket(attachment("agent", deviceId, "ags_e4b", agentHash));
  const client = mockSocket(attachment("client", deviceId, "cls_e4b", clientHash, { scope: FULL, principal_id: ROOM_PRINCIPAL, tenant_id: DEFAULT_TENANT }));
  for (const socket of [agent, client]) attach(doRoom, socket);
  let seq = 0;
  const send = async (payload: Record<string, unknown>) => {
    const corr = `op_e4b_${(seq += 1)}`;
    const body = payload.operation_contract ? { ...payload, operation_id: corr } : payload;
    client.sent.length = 0;
    await doRoom.webSocketMessage(client as unknown as WebSocket, JSON.stringify(envelope("cls_e4b", "operation.request", deviceId, body, corr)));
    const error = client.sent.map((raw) => JSON.parse(raw) as DeviceEnvelope).find((f) => f.type === "error");
    return { corr, code: (error?.payload as { code?: string } | undefined)?.code };
  };
  for (const [payload, code] of [
    [{ op: "ownmesh_fs_read", path: "a.txt" }, "OWNMESH_E_WORKSPACE_ID_REQUIRED"],
    [{ op: "ownmesh_git_status" }, "OWNMESH_E_WORKSPACE_ID_REQUIRED"],
    [{ operation_contract: "ownmesh.operation/1.0", arguments: { action: "fs.read", path: "a.txt" } }, "OWNMESH_E_WORKSPACE_ID_REQUIRED"],
    [{ op: "ownmesh_workspace_show" }, "OWNMESH_E_WORKSPACE_ID_REQUIRED"],
    [{ op: "ownmesh_workspace_show", id: "ws_other" }, "OWNMESH_E_WORKSPACE_NOT_AVAILABLE"],
    [{ op: "ownmesh_workspace_show", id: " ws_other ", workspace_id: "ws_owner" }, "OWNMESH_E_WORKSPACE_NOT_AVAILABLE"],
    [{ op: "ownmesh_fs_read", path: "a.txt", workspace_id: "ws_pending" }, "OWNMESH_E_WORKSPACE_NOT_AVAILABLE"],
  ] as const) {
    const { corr, code: actual } = await send(payload);
    assert.equal(actual, code, JSON.stringify(payload));
    assert.equal(doRoom.router.pending.has(corr), false, JSON.stringify(payload));
  }
  assert.equal(agent.sent.length, 0, "nothing reached the Agent");

  // Positive controls: trimmed ids pass the same gates (show uses visibility).
  for (const payload of [
    { op: "ownmesh_fs_read", path: "a.txt", workspace_id: " ws_owner " },
    { op: "ownmesh_workspace_show", id: " ws_pending " },
  ]) {
    const { corr, code } = await send(payload);
    assert.equal(code, undefined, JSON.stringify(payload));
    assert.equal(doRoom.router.pending.has(corr), true, JSON.stringify(payload));
  }
  const routed = agent.sent.map((raw) => (JSON.parse(raw) as DeviceEnvelope).payload);
  assert.equal(routed.length, 2);
  assert.equal(routed[0]!.workspace_id, "ws_owner");
  assert.equal((routed[1]!.arguments as { id?: string }).id, "ws_pending");
});

test("#318: a client token bound (RFC 8707) to another audience cannot open the client socket", async () => {
  const deviceId = "dev_aud_000001";
  const { doRoom, store } = await room(deviceId);
  const foreign = await store.issueTokens("client_ownmesh_cli", ROOM_PRINCIPAL, "ownmesh.read", undefined, undefined, undefined, "https://other.example/mcp");
  const bound = await store.issueTokens("client_ownmesh_cli", ROOM_PRINCIPAL, "ownmesh.read", undefined, undefined, undefined, `${ROOM_ISSUER}/mcp`);
  const upgrade = async (token: string) => {
    const headers = await internalDoHeaders(ROOM_SECRET, {
      op: "ws", device_id: deviceId, principal_id: ROOM_PRINCIPAL, tenant_id: DEFAULT_TENANT, role: "client", method: "GET", path: "/ws",
    }, { Upgrade: "websocket", origin: ROOM_ISSUER, authorization: `Bearer ${token}`, "x-ownmesh-allowed-origin": ROOM_ISSUER });
    try {
      return (await doRoom.fetch(new Request(`https://device-room/ws?device_id=${deviceId}&role=client`, { headers }))).status;
    } catch (error) {
      if (/101|200 to 599/.test(String(error))) return 101;
      throw error;
    }
  };
  assert.equal(await upgrade(foreign.access_token), 401);
  assert.equal(await upgrade(bound.access_token), 101);
  const clientSession = [...doRoom.router.sessions.values()].find((s) => s.role === "client");
  assert.equal(clientSession?.principal_id, ROOM_PRINCIPAL, "identity recorded for the E4 gate");
});

// ---------------------------------------------------------------------------
// #359 completion waiters
// ---------------------------------------------------------------------------

test("#359 waiters: notify, timeout, not_pending, saturation, and teardown", async () => {
  const waiters = new CompletionWaiters();
  const parked = waiters.wait("op_1", 5_000, () => true);
  assert.equal(waiters.size, 1);
  assert.equal(waiters.notify("op_1"), 1);
  assert.equal(await parked, "completed");
  assert.equal(waiters.size, 0);
  assert.equal(await waiters.wait("op_2", 5_000, () => false), "not_pending");
  assert.equal(await waiters.wait("op_3", 5, () => true), "timeout");
  const many = Array.from({ length: MAX_COMPLETION_WAITERS }, (_, i) => waiters.wait(`op_m${i}`, 5_000, () => true));
  assert.equal(await waiters.wait("op_over", 5_000, () => true), "saturated");
  waiters.closeAll();
  assert.ok((await Promise.all(many)).every((outcome) => outcome === "closed"));
  assert.equal(waiters.size, 0);
});

test("#359: the device result commit wakes a parked /wait immediately", async () => {
  const deviceId = "dev_wake_00001";
  const { doRoom, store, agentHash } = await room(deviceId);
  doRoom.deviceId = deviceId;
  doRoom.router.deviceId = deviceId;
  const operationId = "op_wake_000001";
  const now = Date.now();
  const expiresAt = new Date(now + 60_000).toISOString();
  await store.putMcpOperation({
    operation_id: operationId, tenant_id: DEFAULT_TENANT, principal_id: ROOM_PRINCIPAL, device_id: deviceId, tool: "ownmesh_fs_list",
    status: "pending", summary: "routed", data: {}, truncated: false, next_cursor: null, approval_required: false, warnings: [],
    correlation_id: operationId, expires_at: expiresAt, policy_authority: "ownmesh_device", created_at: new Date(now).toISOString(), updated_at: new Date(now).toISOString(),
  });
  doRoom.router.pending.set(operationId, {
    correlation_id: operationId, type: "fs.list", from_session: "http", created_at: now, expires_at: expiresAt,
    payload: { operation_id: operationId }, dispatch_count: 1,
  });
  const agent = mockSocket(attachment("agent", deviceId, "ags_wake", agentHash));
  attach(doRoom, agent);

  const body = JSON.stringify({ correlation_id: operationId, wait_ms: 5_000 });
  const headers = await internalDoHeaders(ROOM_SECRET, {
    op: "wait", device_id: deviceId, principal_id: ROOM_PRINCIPAL, tenant_id: DEFAULT_TENANT,
    correlation_id: operationId, method: "POST", path: "/wait", body_sha256: await sha256Hex(body),
  });
  const started = Date.now();
  const parked = doRoom.fetch(new Request(`https://device-room/wait?device_id=${deviceId}`, { method: "POST", headers, body }));
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(doRoom.completionWaiters.size, 1);
  await doRoom.webSocketMessage(agent as unknown as WebSocket, JSON.stringify(envelope("ags_wake", "operation.result", deviceId, {
    operation_contract: "ownmesh.operation/1.0", operation_id: operationId, status: "completed", result: { entries: [] },
  }, operationId)));
  const response = await parked;
  assert.equal(((await response.json()) as { outcome: string }).outcome, "completed");
  assert.ok(Date.now() - started < 2_000);
  assert.equal((await store.getMcpOperation(operationId))?.status, "completed", "woken only after the authoritative commit");
  assert.equal(doRoom.router.pending.has(operationId), false);
  const snapshot = (await (doRoom as unknown as { state: DurableObjectState }).state.storage.get(ROOM_STATE_STORAGE_KEY)) as { pending: unknown[] } | undefined;
  assert.equal(snapshot?.pending.length ?? 0, 0);
});

test("#359: /wait rejects unsigned, mismatched, and unbound calls", async () => {
  const deviceId = "dev_waitauth_01";
  const { doRoom } = await room(deviceId);
  const body = JSON.stringify({ correlation_id: "op_a", wait_ms: 10 });
  const unsigned = await doRoom.fetch(new Request(`https://device-room/wait?device_id=${deviceId}`, { method: "POST", body }));
  assert.equal(unsigned.status, 401);
  const headers = await internalDoHeaders(ROOM_SECRET, {
    op: "wait", device_id: deviceId, principal_id: ROOM_PRINCIPAL, tenant_id: DEFAULT_TENANT,
    correlation_id: "op_other", method: "POST", path: "/wait", body_sha256: await sha256Hex(body),
  });
  const mismatched = await doRoom.fetch(new Request(`https://device-room/wait?device_id=${deviceId}`, { method: "POST", headers, body }));
  assert.equal(mismatched.status, 403);
  const tampered = await doRoom.fetch(new Request(`https://device-room/wait?device_id=${deviceId}`, { method: "POST", headers, body: body.replace("10", "20") }));
  assert.equal(tampered.status, 403, "body hash binding");
});

test("#359: /wait refuses a non-finite wait_ms (JSON 1e999 → Infinity)", async () => {
  const deviceId = "dev_waitinf_01";
  const { doRoom } = await room(deviceId);
  const signedWait = async (body: string) => {
    const headers = await internalDoHeaders(ROOM_SECRET, {
      op: "wait", device_id: deviceId, principal_id: ROOM_PRINCIPAL, tenant_id: DEFAULT_TENANT,
      correlation_id: "op_inf", method: "POST", path: "/wait", body_sha256: await sha256Hex(body),
    });
    return doRoom.fetch(new Request(`https://device-room/wait?device_id=${deviceId}`, { method: "POST", headers, body }));
  };
  const infinite = await signedWait('{"correlation_id":"op_inf","wait_ms":1e999}');
  assert.equal(infinite.status, 403);
  assert.equal(((await infinite.json()) as { error?: string }).error, "binding_mismatch");
  const finite = await signedWait('{"correlation_id":"op_inf","wait_ms":5}');
  assert.equal(finite.status, 200, "a finite wait on the same binding is served");
  assert.equal(((await finite.json()) as { outcome?: string }).outcome, "not_pending");
});

test("f07: role=client WebSocket read creates backing operation row and receives Agent result cleanly", async () => {
  const deviceId = "dev_ws_read_f07";
  const { doRoom, store, agentHash, clientHash } = await room(deviceId);
  doRoom.deviceId = deviceId;
  doRoom.router.deviceId = deviceId;
  await store.putWorkspace({
    workspace_id: "ws_f07",
    tenant_id: DEFAULT_TENANT,
    device_id: deviceId,
    owner_principal_id: ROOM_PRINCIPAL,
    version: 1,
    active: true,
    local_generation: "gen_f07_1",
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  });
  const agent = mockSocket(attachment("agent", deviceId, "ags_f07", agentHash));
  const client = mockSocket(attachment("client", deviceId, "cls_f07", clientHash, {
    scope: FULL,
    principal_id: ROOM_PRINCIPAL,
    tenant_id: DEFAULT_TENANT,
  }));
  attach(doRoom, agent);
  attach(doRoom, client);

  const opId = "op_ws_client_f07_1";
  await doRoom.webSocketMessage(
    client as unknown as WebSocket,
    JSON.stringify(envelope("cls_f07", "operation.request", deviceId, {
      op: "ownmesh_fs_read",
      workspace_id: "ws_f07",
      path: "README.md",
    }, opId)),
  );
  assert.equal(agent.sent.length, 1, "sanitized read routed to agent");
  const persisted = await store.getMcpOperation(opId);
  assert.ok(persisted, "backing mcp_operations row persisted before dispatch");
  assert.equal(persisted.status, "pending");
  assert.equal(persisted.workspace_id, "ws_f07");
  assert.equal(persisted.tool, "ownmesh_fs_read");

  // Agent completes the read; DeviceRoom validates the bound row and forwards to client.
  await doRoom.webSocketMessage(
    agent as unknown as WebSocket,
    JSON.stringify(envelope("ags_f07", "operation.result", deviceId, {
      operation_contract: "ownmesh.operation/1.0",
      operation_id: opId,
      status: "completed",
      result: { workspace_id: "ws_f07", content: "hello from ws agent" },
    }, opId)),
  );
  const clientFrames = client.sent.map((raw) => JSON.parse(raw) as DeviceEnvelope);
  assert.equal(clientFrames.length, 1, "client receives operation.result");
  assert.equal(clientFrames[0]!.type, "operation.result");
  assert.equal((clientFrames[0]!.payload.result as { content?: string })?.content, "hello from ws agent");
  const agentErrors = agent.sent.slice(1).map((raw) => JSON.parse(raw) as DeviceEnvelope).filter((f) => f.type === "error");
  assert.equal(agentErrors.length, 0, "no OWNMESH_E_RESULT_REJECTED sent to agent");
  assert.equal((await store.getMcpOperation(opId))?.status, "completed");
  assert.equal(doRoom.router.pending.size, 0);

  // Reusing an existing operation_id from role=client must fail closed without overwriting.
  const beforeAgentCount = agent.sent.length;
  await doRoom.webSocketMessage(
    client as unknown as WebSocket,
    JSON.stringify(envelope("cls_f07", "operation.request", deviceId, {
      op: "ownmesh_fs_read",
      workspace_id: "ws_f07",
      path: "other.md",
    }, opId)),
  );
  assert.equal(agent.sent.length, beforeAgentCount, "conflicting operation_id never reaches agent");
  const conflictFrame = JSON.parse(client.sent.at(-1)!) as DeviceEnvelope;
  assert.equal(conflictFrame.type, "error");
  assert.equal(conflictFrame.payload.code, "OWNMESH_E_OPERATION_ID_CONFLICT");
  assert.equal((await store.getMcpOperation(opId))?.status, "completed", "existing row untouched");

  // Unknown operation_id from Agent still fails closed (strict binding preserved).
  doRoom.router.pending.set("op_forged_unknown", {
    correlation_id: "op_forged_unknown",
    type: "fs.read",
    from_session: "cls_f07",
    created_at: Date.now(),
    expires_at: new Date(Date.now() + 60_000).toISOString(),
    payload: { operation_id: "op_forged_unknown" },
    dispatch_count: 1,
  });
  await doRoom.webSocketMessage(
    agent as unknown as WebSocket,
    JSON.stringify(envelope("ags_f07", "operation.result", deviceId, {
      operation_contract: "ownmesh.operation/1.0",
      operation_id: "op_forged_unknown",
      status: "completed",
      result: { content: "forged" },
    }, "op_forged_unknown")),
  );
  const forgedReply = JSON.parse(agent.sent.at(-1)!) as DeviceEnvelope;
  assert.equal(forgedReply.type, "error");
  assert.equal(forgedReply.payload.code, "OWNMESH_E_RESULT_REJECTED");
  assert.equal(forgedReply.payload.message, "unknown_operation");
});

test("f07: client WS collision with live /mcp op preserves /mcp pending; put conflict/quota never bricks DeviceRoom", async () => {
  const deviceId = "dev_ws_safe_f07";
  const { doRoom, store, agentHash, clientHash } = await room(deviceId);
  doRoom.deviceId = deviceId;
  doRoom.router.deviceId = deviceId;
  const agent = mockSocket(attachment("agent", deviceId, "ags_safe", agentHash));
  const client = mockSocket(attachment("client", deviceId, "cls_safe", clientHash, {
    scope: FULL,
    principal_id: ROOM_PRINCIPAL,
    tenant_id: DEFAULT_TENANT,
  }));
  attach(doRoom, agent);
  attach(doRoom, client);

  // 1. Seed a live in-flight /mcp operation in router.pending.
  const mcpOpId = "op_live_mcp_1";
  const now = Date.now();
  const expiresAt = new Date(now + 60_000).toISOString();
  await store.putMcpOperation({
    operation_id: mcpOpId,
    tenant_id: DEFAULT_TENANT,
    principal_id: ROOM_PRINCIPAL,
    device_id: deviceId,
    tool: "ownmesh_workspace_list",
    status: "pending",
    summary: "routed via mcp",
    data: {},
    truncated: false,
    next_cursor: null,
    approval_required: false,
    warnings: [],
    correlation_id: mcpOpId,
    expires_at: expiresAt,
    policy_authority: "ownmesh_device",
    created_at: new Date(now).toISOString(),
    updated_at: new Date(now).toISOString(),
  });
  doRoom.router.pending.set(mcpOpId, {
    correlation_id: mcpOpId,
    type: "workspace.list",
    from_session: "http",
    created_at: now,
    expires_at: expiresAt,
    payload: { operation_id: mcpOpId },
    dispatch_count: 1,
  });

  // Client WS attempts to reuse the live /mcp correlation_id -> rejected without clobbering /mcp pending.
  await doRoom.webSocketMessage(
    client as unknown as WebSocket,
    JSON.stringify(envelope("cls_safe", "operation.request", deviceId, { op: "ownmesh_workspace_list" }, mcpOpId)),
  );
  const conflictErr = JSON.parse(client.sent.at(-1)!) as DeviceEnvelope;
  assert.equal(conflictErr.type, "error");
  assert.equal(conflictErr.payload.code, "OWNMESH_E_OPERATION_ID_CONFLICT");
  assert.equal(doRoom.router.pending.get(mcpOpId)?.from_session, "http", "live /mcp pending preserved");
  assert.equal(agent.sent.length, 0);

  // Agent can still complete the original /mcp operation cleanly.
  await doRoom.webSocketMessage(
    agent as unknown as WebSocket,
    JSON.stringify(envelope("ags_safe", "operation.result", deviceId, {
      operation_contract: "ownmesh.operation/1.0",
      operation_id: mcpOpId,
      status: "completed",
      result: { workspaces: [] },
    }, mcpOpId)),
  );
  assert.equal((await store.getMcpOperation(mcpOpId))?.status, "completed");

  // 2. ops.put throwing mcp_operation_exists / mcp_operation_quota_exceeded returns per-client
  //    error without setting storageBroken or closing the Agent socket.
  const targetRoom = doRoom as unknown as {
    deviceOpStore: () => Promise<{ ops: { get: (id: string) => Promise<null>; put: () => Promise<void> }; tenantId: string }>;
  };
  for (const [errMsg, expectedCode, opId] of [
    ["mcp_operation_exists:race", "OWNMESH_E_OPERATION_ID_CONFLICT", "op_race_exists"],
    ["mcp_operation_quota_exceeded:tenant=ten_default", "OWNMESH_E_MCP_OP_QUOTA", "op_race_quota"],
  ] as const) {
    targetRoom.deviceOpStore = async () => ({
      tenantId: DEFAULT_TENANT,
      ops: {
        get: async () => null,
        put: async () => {
          throw new Error(errMsg);
        },
      },
    });
    await doRoom.webSocketMessage(
      client as unknown as WebSocket,
      JSON.stringify(envelope("cls_safe", "operation.request", deviceId, { op: "ownmesh_workspace_list" }, opId)),
    );
    const errFrame = JSON.parse(client.sent.at(-1)!) as DeviceEnvelope;
    assert.equal(errFrame.type, "error");
    assert.equal(errFrame.payload.code, expectedCode);
    assert.equal(doRoom.isStorageBroken, false, `${expectedCode} must not brick DeviceRoom`);
    assert.equal(agent.closed, null, `${expectedCode} must not disconnect Agent`);
    assert.equal(doRoom.router.pending.has(opId), false, "staged pending rolled back");
  }
});
