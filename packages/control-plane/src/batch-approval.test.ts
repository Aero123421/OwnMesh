/**
 * Batch approval inbox, v2 set commitment, per-op consume, and deny-all.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { sqliteStore } from "./__tests__/owner-harness.ts";
import { approvalResultPage } from "./approve-ui.ts";
import { authMessages } from "./auth-i18n.ts";
import { handleApprove } from "./mcp.ts";
import { MemoryStore, PENDING_APPROVAL_LIST_LIMIT, type ControlPlaneStore, type McpOperationRecord } from "./store.ts";
import { randomId } from "./util.ts";
import worker, { __setTestStore } from "./index.ts";
import { approvalSetCommitment } from "./owner-auth.ts";

const ctx = {} as ExecutionContext;
const ISSUER = "https://cp.test";

function authProvider(fresh = true): Fetcher {
  return {
    fetch: async (request: Request) =>
      Response.json({
        principal_id: "prin_dev",
        tenant_id: "ten_default",
        display_name: "Dev User",
        fresh,
        purpose: request.headers.get("x-ownmesh-auth-purpose"),
        operation_id: request.headers.get("x-ownmesh-operation-id"),
        commitment: request.headers.get("x-ownmesh-approval-commitment"),
      }),
  } as unknown as Fetcher;
}

async function seed(store: ControlPlaneStore) {
  await store.ensureBootstrap();
  await store.putDevice({
    id: "dev_batch_approval_01abcd",
    tenant_id: "ten_default",
    principal_id: "prin_dev",
    name: "batch",
    hostname: "batch",
    os: "test",
    arch: "x64",
    agent_version: "1.0.0",
    protocol_version: "ownmesh.device/1.0",
    public_key: "pk",
    status: "active",
    revoked: false,
    created_at: new Date().toISOString(),
  });
}

function pendingOp(opId: string, hash: string): McpOperationRecord {
  const now = new Date().toISOString();
  return {
    operation_id: opId,
    tenant_id: "ten_default",
    principal_id: "prin_dev",
    device_id: "dev_batch_approval_01abcd",
    tool: "ownmesh_fs_write",
    status: "approval_required",
    summary: "needs human",
    data: { tool: "ownmesh_fs_write" },
    truncated: false,
    next_cursor: null,
    approval_required: true,
    approval_url: `${ISSUER}/approve?operation_id=${opId}`,
    warnings: [],
    correlation_id: randomId("cor_"),
    policy_authority: "ownmesh_device",
    payload_hash: hash,
    created_at: now,
    updated_at: now,
  };
}

function cookieFrom(response: Response, name: string): string {
  const header = response.headers.getSetCookie?.().join(",") || response.headers.get("set-cookie") || "";
  for (const part of header.split(/,(?=\s*[^;]+=)/)) {
    const token = part.trim();
    if (token.startsWith(`${name}=`)) return token.split(";", 1)[0]!;
  }
  return "";
}

test("GET /approve lists pending ops without a presence cookie", async () => {
  const store = new MemoryStore();
  await seed(store);
  const opId = randomId("op_");
  await store.putMcpOperation(pendingOp(opId, "a".repeat(64)));
  const listed = await handleApprove(new Request(`${ISSUER}/approve`), store, {
    issuer: ISSUER,
    principal: { id: "prin_dev", tenant_id: "ten_default" },
    originAllowed: true,
  });
  assert.equal(listed.status, 200);
  const html = await listed.text();
  assert.match(html, /Review pending operations/);
  assert.match(html, new RegExp(opId));
  assert.match(html, /Deny all pending/);
});

test("deny-all consumes each pending op once without a passkey assertion", async () => {
  const store = new MemoryStore();
  await seed(store);
  const first = randomId("op_");
  const second = randomId("op_");
  await store.putMcpOperation(pendingOp(first, "a".repeat(64)));
  await store.putMcpOperation(pendingOp(second, "b".repeat(64)));
  const inbox = await handleApprove(new Request(`${ISSUER}/approve`), store, {
    issuer: ISSUER,
    principal: { id: "prin_dev", tenant_id: "ten_default" },
    originAllowed: true,
  });
  assert.equal(inbox.status, 200);
  const csrf = cookieFrom(inbox, "__Host-ownmesh_approve_list");
  assert.match(csrf, /^__Host-ownmesh_approve_list=csrf_/);
  const html = await inbox.text();
  const token = html.match(/name="csrf_token" value="([^"]+)"/)?.[1];
  assert.ok(token);

  const deliveries: string[] = [];
  const denied = await handleApprove(
    new Request(`${ISSUER}/approve`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        origin: ISSUER,
        cookie: csrf,
      },
      body: JSON.stringify({ decision: "deny_all", csrf_token: token }),
    }),
    store,
    {
      issuer: ISSUER,
      principal: { id: "prin_dev", tenant_id: "ten_default" },
      originAllowed: true,
      routeToDevice: async (_deviceId, operation) => {
        deliveries.push(String(
          (operation.payload.arguments as { target_operation_id?: string } | undefined)?.target_operation_id,
        ));
        return { status: "routed_to_device" };
      },
    },
  );
  assert.equal(denied.status, 200, await denied.clone().text());
  const body = await denied.json() as { ok?: boolean; decision?: string; results?: Array<{ ok: boolean }> };
  assert.equal(body.ok, true);
  assert.equal(body.decision, "deny_all");
  assert.equal(body.results?.every((row) => row.ok), true);
  assert.equal(deliveries.sort().join(","), [first, second].sort().join(","));
});

test("batch GET fails closed without a payload hash; POST consumes each selected op once", async () => {
  const store = new MemoryStore();
  await seed(store);
  const first = "op_batch_aaa";
  const second = "op_batch_bbb";
  await store.putMcpOperation(pendingOp(first, "a".repeat(64)));
  await store.putMcpOperation({
    ...pendingOp(second, ""),
    payload_hash: undefined,
  });
  const missingHash = await handleApprove(
    new Request(`${ISSUER}/approve?ids=${first}&ids=${second}`),
    store,
    { issuer: ISSUER, principal: { id: "prin_dev", tenant_id: "ten_default" } },
  );
  assert.equal(missingHash.status, 400);
  assert.equal(((await missingHash.json()) as { error?: string }).error, "invalid_request");

  await store.putMcpOperation({
    ...pendingOp("op_batch_ccc", "c".repeat(64)),
    operation_id: "op_batch_ccc",
  });
  // Replace the hash-less row by using a third valid op instead of mutating Maps.
  const ids = `${ISSUER}/approve?ids=${first}&ids=op_batch_ccc`;
  const page = await handleApprove(new Request(ids), store, {
    issuer: ISSUER,
    principal: { id: "prin_dev", tenant_id: "ten_default" },
  });
  assert.equal(page.status, 200, await page.clone().text());
  const pageHtml = await page.text();
  assert.match(pageHtml, /Review the exact selected set/);
  const csrf = pageHtml.match(/name="csrf_token" value="([^"]+)"/)?.[1];
  const txIds = [...pageHtml.matchAll(/name="transaction_id" value="([^"]+)"/g)].map((match) => match[1]!);
  assert.equal(txIds.length, 2);
  assert.ok(csrf);

  const deliveries: string[] = [];
  const posted = await handleApprove(
    new Request(ids, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        origin: ISSUER,
      },
      body: JSON.stringify({
        decision: "approve",
        csrf_token: csrf,
        transaction_ids: txIds,
        payload_hash: "f".repeat(64),
        commitment: "e".repeat(64),
      }),
    }),
    store,
    {
      issuer: ISSUER,
      principal: { id: "prin_dev", tenant_id: "ten_default" },
      originAllowed: true,
      routeToDevice: async (_deviceId, operation) => {
        deliveries.push(String(
          (operation.payload.arguments as { target_operation_id?: string } | undefined)?.target_operation_id,
        ));
        return { status: "routed_to_device" };
      },
    },
  );
  assert.equal(posted.status, 200, await posted.clone().text());
  const body = await posted.json() as { ok?: boolean; results?: Array<{ ok: boolean }> };
  assert.equal(body.ok, true);
  assert.equal(deliveries.sort().join(","), [first, "op_batch_ccc"].sort().join(","));
});

test("worker batch approve requires AUTH_PROVIDER fresh attestation bound to the commitment", async () => {
  const store = new MemoryStore();
  await seed(store);
  const first = "op_fresh_aaa";
  const second = "op_fresh_bbb";
  await store.putMcpOperation(pendingOp(first, "a".repeat(64)));
  await store.putMcpOperation(pendingOp(second, "b".repeat(64)));
  __setTestStore(store);
  try {
    const stale = await worker.fetch(
      new Request(`${ISSUER}/approve?ids=${second}&ids=${first}`),
      { OAUTH_ISSUER: ISSUER, AUTH_PROVIDER: authProvider(false) },
      ctx,
    );
    assert.equal(stale.status, 401);
    assert.equal(((await stale.json()) as { error?: string }).error, "fresh_authentication_required");

    let providerRequest: Request | undefined;
    const provider = {
      fetch: async (request: Request) => {
        providerRequest = request;
        return Response.json({
          principal_id: "prin_dev",
          tenant_id: "ten_default",
          fresh: true,
        });
      },
    } as unknown as Fetcher;
    const fresh = await worker.fetch(
      new Request(`${ISSUER}/approve?ids=${second}&ids=${first}`),
      { OAUTH_ISSUER: ISSUER, AUTH_PROVIDER: provider },
      ctx,
    );
    assert.equal(fresh.status, 200, await fresh.clone().text());
    const expected = await approvalSetCommitment([
      { operation_id: first, payload_hash: "a".repeat(64) },
      { operation_id: second, payload_hash: "b".repeat(64) },
    ]);
    assert.equal(providerRequest?.headers.get("x-ownmesh-auth-purpose"), "approve");
    assert.equal(providerRequest?.headers.get("x-ownmesh-require-fresh"), "true");
    assert.equal(providerRequest?.headers.get("x-ownmesh-approval-commitment"), expected);
    assert.equal(providerRequest?.headers.get("x-ownmesh-operation-id"), null);
  } finally {
    __setTestStore(null);
  }
});

// #443: deny-all states its scope, reports leftovers, and never calls a
// partial outcome a full denial.

const PRINCIPAL = { id: "prin_dev", tenant_id: "ten_default" };

/** `count` undecided ops, oldest first: op_scope_000 is the oldest. */
async function seedPending(store: ControlPlaneStore, count: number): Promise<string[]> {
  const ids: string[] = [];
  for (let index = 0; index < count; index++) {
    const id = `op_scope_${String(index).padStart(3, "0")}`;
    const at = new Date(Date.UTC(2026, 11, 1, 0, 0, index)).toISOString();
    await store.putMcpOperation({ ...pendingOp(id, "a".repeat(64)), created_at: at, updated_at: at });
    ids.push(id);
  }
  return ids;
}

async function openInbox(store: ControlPlaneStore) {
  const inbox = await handleApprove(new Request(`${ISSUER}/approve`), store, { issuer: ISSUER, principal: PRINCIPAL, originAllowed: true });
  assert.equal(inbox.status, 200);
  const html = await inbox.text();
  return {
    html,
    listed: [...html.matchAll(/name="ids" value="([^"]+)"/g)].map((match) => match[1]!),
    cookie: cookieFrom(inbox, "__Host-ownmesh_approve_list"),
    token: html.match(/name="csrf_token" value="([^"]+)"/)?.[1] ?? "",
  };
}

async function denyAll(
  store: ControlPlaneStore,
  inbox: { cookie: string; token: string },
  opts: { json: boolean; failFor?: Set<string> },
) {
  const headers: Record<string, string> = { origin: ISSUER, cookie: inbox.cookie };
  if (opts.json) {
    headers["content-type"] = "application/json";
    headers.accept = "application/json";
  } else {
    headers["content-type"] = "application/x-www-form-urlencoded";
  }
  return handleApprove(new Request(`${ISSUER}/approve`, {
    method: "POST",
    headers,
    body: opts.json
      ? JSON.stringify({ decision: "deny_all", csrf_token: inbox.token })
      : new URLSearchParams({ decision: "deny_all", csrf_token: inbox.token }),
  }), store, {
    issuer: ISSUER,
    principal: PRINCIPAL,
    originAllowed: true,
    routeToDevice: async (_deviceId, operation) => {
      const target = String((operation.payload.arguments as { target_operation_id?: string } | undefined)?.target_operation_id);
      return opts.failFor?.has(target) ? { status: "device_offline" } : { status: "routed_to_device" };
    },
  });
}

test("inbox states the deny-all scope at 0, 1, 32, and 33 undecided operations", async () => {
  const en = authMessages("en-US").approve;
  const limitNote = en.listLimited(PENDING_APPROVAL_LIST_LIMIT);
  for (const count of [0, 1, 32, 33]) {
    const store = new MemoryStore();
    await seed(store);
    const ids = await seedPending(store, count);
    const inbox = await openInbox(store);
    const shown = Math.min(count, PENDING_APPROVAL_LIST_LIMIT);
    assert.equal(inbox.listed.length, shown, `${count} listed`);
    assert.deepEqual(inbox.listed, ids.slice(-shown).reverse(), "newest first");
    assert.equal(inbox.html.includes(limitNote), count >= PENDING_APPROVAL_LIST_LIMIT, `${count} limit note`);
    assert.equal(inbox.html.includes('value="deny_all"'), count > 0);
    if (count > 0) assert.ok(inbox.html.includes(en.confirmDenyAll(shown)), `${count} confirm text`);
    assert.ok(!inbox.html.includes("Deny every pending operation"), "no unconditional 'every' claim");
  }
});

test("deny-all over 33 handles one page, reports the leftover, and the inbox then shows it", async () => {
  const store = new MemoryStore();
  await seed(store);
  const ids = await seedPending(store, 33);
  const denied = await denyAll(store, await openInbox(store), { json: true });
  assert.equal(denied.status, 200, await denied.clone().text());
  const body = await denied.json() as {
    ok: boolean; results: Array<{ operation_id: string; ok: boolean }>;
    remaining_pending: number; remaining_pending_truncated: boolean;
  };
  assert.equal(body.ok, true);
  assert.equal(body.results.length, PENDING_APPROVAL_LIST_LIMIT);
  assert.ok(!body.results.some((row) => row.operation_id === ids[0]), "the oldest op was outside the page");
  assert.equal(body.remaining_pending, 1);
  assert.equal(body.remaining_pending_truncated, false);

  // Decided rows wait for their device result but no longer hide the leftover.
  const after = await openInbox(store);
  assert.deepEqual(after.listed, [ids[0]]);
  assert.ok(!after.html.includes(authMessages("en-US").approve.listLimited(PENDING_APPROVAL_LIST_LIMIT)));
});

test("deny-all result pages separate full, partial, and leftover outcomes", async () => {
  const en = authMessages("en-US").approve;
  const full = new MemoryStore();
  await seed(full);
  await seedPending(full, 2);
  const fullPage = await (await denyAll(full, await openInbox(full), { json: false })).text();
  assert.ok(fullPage.includes(en.denyAllHeading));
  assert.ok(fullPage.includes(en.denyAllIntro));
  assert.ok(fullPage.includes(en.denyAllCount(2, 2)));
  assert.ok(fullPage.includes(en.denyAllNoneRemaining));
  assert.ok(!fullPage.includes(en.denyAllPartialHeading));

  const partial = new MemoryStore();
  await seed(partial);
  const ids = await seedPending(partial, 33);
  const response = await denyAll(partial, await openInbox(partial), { json: false, failFor: new Set([ids[32]!]) });
  assert.equal(response.status, 200);
  const page = await response.text();
  assert.ok(page.includes(en.denyAllPartialHeading));
  assert.ok(page.includes(en.denyAllPartialIntro));
  assert.ok(!page.includes(en.denyAllIntro), "the all-denied wording is not used for a partial result");
  assert.ok(page.includes(en.denyAllCount(31, 32)));
  assert.ok(page.includes(en.denyAllRemaining(1)));
  assert.ok(page.includes(`<a href="/approve">${en.backToInbox}</a>`));
});

test("deny-all result says when the leftover reaches the inbox bound", () => {
  const ja = authMessages("ja-JP").approve;
  const rows = Array.from({ length: 2 }, (_, index) => ({ operation_id: `op_r${index}`, ok: true }));
  return approvalResultPage("ja-JP", { kind: "deny_all", rows, remaining: PENDING_APPROVAL_LIST_LIMIT, limit: PENDING_APPROVAL_LIST_LIMIT })
    .text()
    .then((page) => {
      assert.ok(page.includes(ja.denyAllRemainingMany(PENDING_APPROVAL_LIST_LIMIT)));
      assert.ok(page.includes(ja.backToInbox));
    });
});

test("sqlite: the pending inbox skips decided rows before the limit and tolerates malformed data", async () => {
  const { store, db } = sqliteStore();
  await seed(store);
  const ids = await seedPending(store, 34);
  const bound = ids.slice(-PENDING_APPROVAL_LIST_LIMIT);
  for (const id of bound) {
    db.prepare("UPDATE mcp_operations SET data_json = ? WHERE operation_id = ?")
      .run(JSON.stringify({ tool: "ownmesh_fs_write", approval_transaction_id: `apr_${id}` }), id);
  }
  db.prepare("UPDATE mcp_operations SET data_json = ? WHERE operation_id = ?").run("{not json", ids[1]!);
  db.prepare("UPDATE mcp_operations SET data_json = ? WHERE operation_id = ?")
    .run(JSON.stringify({ approval_transaction_id: "   " }), ids[0]!);
  const listed = await store.listPendingMcpApprovals({ tenantId: PRINCIPAL.tenant_id, principalId: PRINCIPAL.id });
  assert.deepEqual(listed.map((op) => op.operation_id), [ids[1], ids[0]]);
});
