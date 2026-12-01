/**
 * #375 tamper-evident audit ledger: hash chain, standalone verifier, sealed
 * NDJSON export, tail-truncation detection, and D1 checkpoints.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {
  AUDIT_GENESIS,
  AuditLedgerDO,
  appendAuditLedger,
  buildAuditEntry,
  verifyAuditChain,
  verifyAuditExport,
  type AuditLedgerEntry,
} from "./audit-ledger.ts";
import { kvState, namespaceOf } from "./__tests__/sre-harness.ts";
import { sqliteStore } from "./__tests__/owner-harness.ts";
import worker, { __setTestStore } from "./index.ts";
import { MemoryStore, createStore, type SqlDatabase } from "./store.ts";

const SECRET = "audit-ledger-test-secret-000000000000";

async function chainOf(n: number): Promise<AuditLedgerEntry[]> {
  const out: AuditLedgerEntry[] = [];
  let prev = { seq: 0, hash: AUDIT_GENESIS };
  for (let i = 0; i < n; i += 1) {
    const e = await buildAuditEntry(prev, { kind: "device.contained", actor: "owner", subject: `dev_${i}`, detail: { mode: "wipe", i }, ts_ms: 1000 + i });
    out.push(e);
    prev = { seq: e.seq, hash: e.entry_hash };
  }
  return out;
}

test("verifyAuditChain accepts an intact chain and catches modified, reordered, and deleted entries", async () => {
  const entries = await chainOf(5);
  const ok = await verifyAuditChain(entries);
  assert.equal(ok.ok, true);
  assert.equal(ok.ok && ok.head_hash, entries[4]!.entry_hash);

  const modified = entries.map((e) => ({ ...e, detail: { ...e.detail } }));
  modified[2]!.detail.mode = "revoke";
  assert.deepEqual(await verifyAuditChain(modified), { ok: false, index: 2, error: "entry_hash_mismatch" });

  const reordered = [entries[0]!, entries[2]!, entries[1]!, entries[3]!, entries[4]!];
  assert.deepEqual(await verifyAuditChain(reordered), { ok: false, index: 1, error: "prev_hash_mismatch" });

  const deleted = [entries[0]!, entries[1]!, entries[3]!, entries[4]!];
  assert.deepEqual(await verifyAuditChain(deleted), { ok: false, index: 2, error: "prev_hash_mismatch" });

  // Rehashing a modified entry still breaks the next link.
  const rehashed = entries.map((e) => ({ ...e }));
  const forged = await buildAuditEntry({ seq: 2, hash: entries[1]!.entry_hash }, { kind: "device.contained", actor: "owner", subject: "dev_x", ts_ms: 1 });
  rehashed[2] = forged;
  assert.deepEqual(await verifyAuditChain(rehashed), { ok: false, index: 3, error: "prev_hash_mismatch" });

  assert.deepEqual(await verifyAuditChain(entries.slice(1)), { ok: false, index: 0, error: "genesis_mismatch" });
  assert.equal((await verifyAuditChain(entries.slice(1), entries[0]!.entry_hash)).ok, true);
});

async function exportFrom(ledger: AuditLedgerDO): Promise<{ status: number; body: string; headers: Headers }> {
  const res = await ledger.fetch(new Request("https://audit-ledger/export"));
  return { status: res.status, body: await res.text(), headers: res.headers };
}

test("AuditLedgerDO appends a monotonic chain and exports sealed NDJSON that detects tampering and truncation", async () => {
  const { store, db } = sqliteStore();
  void store;
  const adapter = (store as unknown as { db: SqlDatabase }).db;
  const archived: string[] = [];
  const ledger = new AuditLedgerDO(kvState(), {
    SESSION_SECRET: SECRET,
    DB: adapter,
    AUDIT_ARCHIVE: { put: async (key: string) => { archived.push(key); return null; } },
  });
  // Concurrent appends still form one gap-free chain.
  const appended = await Promise.all(["a", "b", "c", "d"].map((subject) =>
    ledger.fetch(new Request("https://audit-ledger/append", {
      method: "POST", body: JSON.stringify({ kind: "lockdown.triggered", actor: "break_glass", subject, detail: { epoch: 1 } }),
    })).then((r) => r.json() as Promise<{ seq: number }>)));
  assert.deepEqual(appended.map((a) => a.seq).sort(), [1, 2, 3, 4]);
  const bad = await ledger.fetch(new Request("https://audit-ledger/append", { method: "POST", body: JSON.stringify({ kind: "x y", actor: "a", subject: "s" }) }));
  assert.equal(bad.status, 400);

  const exported = await exportFrom(ledger);
  assert.equal(exported.status, 200);
  assert.equal(exported.headers.get("content-type"), "application/x-ndjson");
  const verdict = await verifyAuditExport(SECRET, exported.body);
  assert.equal(verdict.ok, true);
  assert.equal(verdict.ok && verdict.manifest.entry_count, 4);
  assert.equal(archived.length, 1);

  const lines = exported.body.trimEnd().split("\n");
  // Tail truncation: chain-walk alone passes, the sealed manifest does not.
  const truncated = [...lines.slice(0, 3), lines[4]!].join("\n");
  assert.equal((await verifyAuditExport(SECRET, truncated)).ok, false);
  // Modified entry.
  const edited = exported.body.replace('"subject":"b"', '"subject":"z"').replace('"subject":"a"', '"subject":"z"');
  assert.equal((await verifyAuditExport(SECRET, edited)).ok, false);
  // Re-sealing requires the server secret.
  assert.deepEqual(await verifyAuditExport("wrong-secret", exported.body), { ok: false, error: "manifest_signature" });
  // Truncated, case-flipped, or non-string manifest signatures are all refused.
  const manifest = JSON.parse(lines.at(-1)!) as { sig: string };
  for (const sig of [manifest.sig.slice(0, -2), manifest.sig.toUpperCase(), 7]) {
    const forged = [...lines.slice(0, -1), JSON.stringify({ ...manifest, sig })].join("\n");
    assert.deepEqual(await verifyAuditExport(SECRET, forged), { ok: false, error: "manifest_signature" });
  }

  const partial = await ledger.fetch(new Request("https://audit-ledger/export?from_seq=3"));
  const suffix = await verifyAuditExport(SECRET, await partial.text());
  assert.equal(suffix.ok && suffix.manifest.first_seq, 3);
  assert.equal(suffix.ok && suffix.manifest.last_seq, 4);
  assert.equal(partial.headers.get("x-ownmesh-audit-archive"), null);
  assert.equal(archived.length, 1, "the partial export does not overwrite the R2 export");
  const checkpoint = db.prepare("SELECT seq, entry_hash, entry_count, r2_key FROM audit_chain_checkpoints").get() as Record<string, unknown>;
  assert.equal(checkpoint.seq, 4);
  assert.equal(checkpoint.entry_count, 4);
  assert.equal(checkpoint.entry_hash, verdict.ok && verdict.manifest.head_hash);
  assert.equal(checkpoint.r2_key, archived[0]);
});

test("AuditLedgerDO export works with no archive bucket and no D1", async () => {
  const ledger = new AuditLedgerDO(kvState(), { SESSION_SECRET: SECRET });
  const empty = await exportFrom(ledger);
  assert.equal((await verifyAuditExport(SECRET, empty.body)).ok, true);
  await ledger.append({ kind: "device.wipe_acked", actor: "device", subject: "dev_1" });
  const one = await exportFrom(ledger);
  const verdict = await verifyAuditExport(SECRET, one.body);
  assert.equal(verdict.ok && verdict.entries.length, 1);
  assert.equal(one.headers.get("x-ownmesh-audit-archive"), null);
});

test("audit exports only the bearer's tenant chain and challenges mismatched audiences", async () => {
  const store = new MemoryStore();
  const issuer = "https://audit.example";
  const ledgers = new Map<string, AuditLedgerDO>();
  const env = {
    SESSION_SECRET: SECRET, OAUTH_ISSUER: issuer,
    AUDIT_LEDGER: namespaceOf((scope) => {
      let ledger = ledgers.get(scope);
      if (!ledger) {
        ledger = new AuditLedgerDO(kvState(), { SESSION_SECRET: SECRET });
        ledgers.set(scope, ledger);
      }
      return ledger;
    }),
  };
  const scopes = ["ten_first", "ten_second"];
  __setTestStore(store);
  try {
    for (const tenant of scopes) {
      await store.ensurePrincipal(`prin_${tenant}`, tenant, "human", tenant);
      assert.equal(await appendAuditLedger(env, { kind: "device.contained", actor: "owner", subject: `dev_${tenant}` }, tenant), true);
    }
    const ctx = {} as ExecutionContext;
    const first = await store.issueTokens("client_a", "prin_ten_first", "ownmesh.admin", undefined, undefined, undefined, `${issuer}/mcp`);
    const request = (token: string, query = "") => worker.fetch(new Request(`${issuer}/v2/admin/audit/export${query}`, {
      headers: { authorization: `Bearer ${token}` },
    }), env, ctx);
    const result = await request(first.access_token, "?tenant_id=ten_second");
    assert.equal(result.status, 200);
    const verified = await verifyAuditExport(SECRET, await result.text());
    assert.deepEqual(verified.ok && verified.entries.map(({ subject }) => subject), ["dev_ten_first"]);

    const deployment = await request(first.access_token, "?scope=deployment");
    assert.equal(deployment.status, 403);
    assert.equal(deployment.headers.get("www-authenticate"), "Bearer");
    const mismatch = await store.issueTokens("client_a", "prin_ten_first", "ownmesh.admin", undefined, undefined, undefined, "https://other.example/mcp");
    const unauthorized = await request(mismatch.access_token);
    assert.equal(unauthorized.status, 401);
    assert.equal(unauthorized.headers.get("www-authenticate"), "Bearer");
  } finally {
    __setTestStore(null);
  }
});

test("admin metrics reports observed D1 fingerprints across request stores", async () => {
  const { store } = sqliteStore();
  const db = (store as unknown as { db: SqlDatabase }).db as unknown as D1Database;
  const env = { DB: db, SESSION_SECRET: SECRET };
  const writer = createStore(env);
  await writer.ensureBootstrap();
  const token = await writer.issueTokens("client_ownmesh_cli", "prin_dev", "ownmesh.admin");
  const response = await worker.fetch(new Request("https://audit.example/v2/admin/metrics", {
    headers: { authorization: `Bearer ${token.access_token}` },
  }), env, {} as ExecutionContext);
  assert.equal(response.status, 200);
  const result = await response.json() as { d1_telemetry: { fingerprints: Array<{ fingerprint: string }> } };
  assert.ok(result.d1_telemetry.fingerprints.some(({ fingerprint }) => fingerprint === "oauth.token.issue"));
});
