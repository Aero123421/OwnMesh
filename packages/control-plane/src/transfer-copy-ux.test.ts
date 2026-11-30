/**
 * #350/#351 `ownmesh_copy` UX through the real MCP handlers: sensitive-path
 * hard deny on both /mcp and /mcp/v2, `on_conflict` translation to the legacy
 * CAS, and progress fields on the public transfer view.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { handleMcp, OperationTracker, publicTransferMeta, type OperationRouter, type TransferPlanMeta } from "./mcp.ts";
import { handleMcpV2 } from "./mcp-v2-handler.ts";
import { MemoryStore } from "./store.ts";

const SECRET = "transfer-copy-ux-test-secret";

async function fixture() {
  const store = new MemoryStore();
  await store.ensureBootstrap();
  const token = (await store.issueTokens("client_copy", "prin_dev", "ownmesh.read ownmesh.write")).access_token;
  const now = new Date().toISOString();
  for (const id of ["dev_source", "dev_destination"]) {
    await store.putDevice({ id, tenant_id: "ten_default", principal_id: "prin_dev", name: id, hostname: id, os: "test", arch: "test", agent_version: "test", protocol_version: "ownmesh.device/1.0", public_key: "ab".repeat(32), revoked: false, created_at: now, status: "active" });
  }
  await store.putWorkspace({ workspace_id: "ws_source", tenant_id: "ten_default", device_id: "dev_source", owner_principal_id: "prin_dev", version: 1, local_generation: "wsg_11111111111111111111111111111111", active: true, created_at: now, updated_at: now });
  await store.putWorkspace({ workspace_id: "ws_destination", tenant_id: "ten_default", device_id: "dev_destination", owner_principal_id: "prin_dev", version: 1, local_generation: "wsg_22222222222222222222222222222222", active: true, created_at: now, updated_at: now });
  const routed: string[] = [];
  const router: OperationRouter = {
    async routeToDevice(deviceId) { routed.push(deviceId); return { status: "routed_to_device" }; },
    async routeLiveToDevice(deviceId) { routed.push(deviceId); return { status: "routed_to_device" }; },
  };
  return { store, token, router, routed };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;

function rpcRequest(url: string, token: string, name: string, args: Record<string, unknown>): Request {
  return new Request(url, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
  });
}

const options = () => ({ tracker: new OperationTracker(), transferTicketSecret: SECRET });

async function copyV2(f: Fixture, args: Record<string, unknown>) {
  const res = await handleMcpV2(rpcRequest("https://cp.test/mcp/v2", f.token, "ownmesh_copy", args), f.store, new URL("https://cp.test/mcp/v2"), f.router, options());
  return (await res.json()) as { result?: { isError?: boolean; structuredContent?: Record<string, unknown> } };
}

const plan = {
  action: "plan", source_device_id: "dev_source", destination_device_id: "dev_destination",
  source_workspace_id: "ws_source", destination_workspace_id: "ws_destination",
  source_path: "in/report.pdf", destination_path: "out/report.pdf",
};

test("sensitive paths are hard-denied on /mcp/v2 ownmesh_copy and on the legacy /mcp transfer plan", async () => {
  const f = await fixture();
  for (const [field, path] of [["source_path", "proj/.env.production"], ["destination_path", "home/.ssh/authorized_keys"], ["source_path", "certs/server.PEM"]] as const) {
    const denied = await copyV2(f, { ...plan, [field]: path, idempotency_key: `deny-${field}-${path}` });
    assert.equal(denied.result?.isError, true, path);
    assert.equal(denied.result?.structuredContent?.error, "sensitive_path_denied", path);
  }
  const legacy = await handleMcp(rpcRequest("https://cp.test/mcp", f.token, "ownmesh_transfer_plan", {
    ...plan, action: undefined, source_path: "keys/deploy.key", idempotency_key: "legacy-deny",
  }), f.store, new URL("https://cp.test/mcp"), f.router, options());
  const legacyBody = (await legacy.json()) as { error?: { message: string } };
  assert.equal(legacyBody.error?.message, "sensitive_path_denied");
  assert.deepEqual(f.routed, [], "denied plans never reach a device");
});

test("on_conflict: overwrite maps to the if_match CAS; fail is create-only; rename is refused explicitly", async () => {
  const f = await fixture();
  const sha = "c".repeat(64);
  const overwrite = await copyV2(f, { ...plan, on_conflict: "overwrite", if_match_sha256: sha, idempotency_key: "ow-1" });
  assert.notEqual(overwrite.result?.isError, true, JSON.stringify(overwrite));
  const transfer = (overwrite.result?.structuredContent?.data as { transfer: Record<string, unknown> }).transfer;
  assert.equal(transfer.overwrite_expected_sha256, sha);
  assert.equal(transfer.state, "planned");

  const createOnly = await copyV2(f, { ...plan, on_conflict: "fail", idempotency_key: "fail-1" });
  const createTransfer = (createOnly.result?.structuredContent?.data as { transfer: Record<string, unknown> }).transfer;
  assert.equal("overwrite_expected_sha256" in createTransfer, false);

  const missing = await copyV2(f, { ...plan, on_conflict: "overwrite", idempotency_key: "ow-2" });
  assert.deepEqual([missing.result?.structuredContent?.error, missing.result?.structuredContent?.field], ["invalid_argument", "if_match_sha256"]);
  const rename = await copyV2(f, { ...plan, on_conflict: "rename", idempotency_key: "rn-1" });
  assert.equal(rename.result?.structuredContent?.error, "on_conflict_unsupported");
});

test("publicTransferMeta exposes total_bytes / bytes_transferred / progress_pct only when known", () => {
  const meta = {
    transfer_id: "tr_1", tenant_id: "ten_default", principal_id: "prin_dev", source_device_id: "dev_source", destination_device_id: "dev_destination",
    source_workspace_id: "ws_source", destination_workspace_id: "ws_destination", source_path: "in/a", destination_path: "out/a",
    source_workspace_version: 1, destination_workspace_version: 1, epoch: 1, fence: 1, ttl_seconds: 600, expires_at: new Date().toISOString(),
    state: "ready", source_size_bytes: 4096,
  } as TransferPlanMeta;
  const pick = (m: TransferPlanMeta) => {
    const view = publicTransferMeta(m);
    return { total: view.total_bytes, sent: view.bytes_transferred, pct: view.progress_pct };
  };
  assert.deepEqual(pick(meta), { total: 4096, sent: 0, pct: 0 });
  assert.deepEqual(pick({ ...meta, state: "sending" }), { total: 4096, sent: undefined, pct: undefined });
  assert.deepEqual(pick({ ...meta, state: "completed" }), { total: 4096, sent: 4096, pct: 100 });
  assert.deepEqual(pick({ ...meta, state: "planned", source_size_bytes: undefined }), { total: undefined, sent: undefined, pct: undefined });
  assert.equal(JSON.stringify(publicTransferMeta(meta)).includes("in/a"), false, "paths stay private");
});
