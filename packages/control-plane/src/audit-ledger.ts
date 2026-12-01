/**
 * Tamper-evident audit ledger (#375).
 *
 * Each `AuditLedgerDO` stores one append-only chain: tenant device events or
 * deployment lockdown events. Each entry has a monotonic
 * `seq` and `entry_hash = SHA-256(prev_hash || "\n" || canonical_entry)`, so a
 * modified, reordered, or deleted middle entry breaks the chain. Truncating
 * the tail cannot be seen by chain-walking alone; the HMAC-sealed manifest
 * pins `entry_count`, `last_seq`, `head_hash`, and the exact NDJSON digest.
 *
 * Exports are NDJSON (`{"type":"entry",...}` lines, then one
 * `{"type":"manifest",...}` line). Default exports checkpoint in D1 on a
 * best-effort basis and archive to R2 when `AUDIT_ARCHIVE` is bound.
 * Caller-selected ranges are read-only.
 */
import { constantTimeEqual, json, sha256Hex, stableStringify } from "./util.ts";

export const AUDIT_GENESIS = "0".repeat(64);
const MANIFEST_CONTEXT = "ownmesh.audit-manifest/v2\n";
const NAME = /^[A-Za-z0-9_.:-]{1,64}$/;
const SUBJECT = /^[A-Za-z0-9_.:@-]{0,128}$/;
export const AUDIT_LEDGER_MAX_ENTRIES = 50_000;
export const AUDIT_EXPORT_MAX = 5_000;

export type AuditDetail = Record<string, string | number | boolean | null>;

export type AuditLedgerInput = { kind: string; actor: string; subject: string; detail?: AuditDetail; ts_ms?: number };

export type AuditLedgerEntry = {
  seq: number;
  ts_ms: number;
  kind: string;
  actor: string;
  subject: string;
  detail: AuditDetail;
  prev_hash: string;
  entry_hash: string;
};

export type AuditManifest = {
  v: 2;
  alg: "HMAC-SHA256";
  entry_count: number;
  first_seq: number | null;
  last_seq: number | null;
  genesis_prev_hash: string;
  head_hash: string;
  ndjson_sha256: string;
  created_at_ms: number;
};

export type SignedAuditManifest = AuditManifest & { sig: string };

/** Normalize a caller-supplied event; returns null when it is not storable. */
export function normalizeAuditInput(input: unknown): Omit<AuditLedgerInput, "ts_ms"> | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const raw = input as Record<string, unknown>;
  if (typeof raw.kind !== "string" || !NAME.test(raw.kind)) return null;
  if (typeof raw.actor !== "string" || !NAME.test(raw.actor)) return null;
  if (typeof raw.subject !== "string" || !SUBJECT.test(raw.subject)) return null;
  const detail: AuditDetail = {};
  if (raw.detail !== undefined) {
    if (!raw.detail || typeof raw.detail !== "object" || Array.isArray(raw.detail)) return null;
    const entries = Object.entries(raw.detail as Record<string, unknown>);
    if (entries.length > 16) return null;
    for (const [key, value] of entries) {
      if (!NAME.test(key)) return null;
      if (typeof value === "string") detail[key] = value.slice(0, 256);
      else if (typeof value === "number" && Number.isFinite(value)) detail[key] = value;
      else if (typeof value === "boolean" || value === null) detail[key] = value;
      else return null;
    }
  }
  return { kind: raw.kind, actor: raw.actor, subject: raw.subject, detail };
}

export function canonicalAuditEntry(e: Pick<AuditLedgerEntry, "seq" | "ts_ms" | "kind" | "actor" | "subject" | "detail">): string {
  return stableStringify({ seq: e.seq, ts_ms: e.ts_ms, kind: e.kind, actor: e.actor, subject: e.subject, detail: e.detail });
}

export async function chainHash(prevHash: string, canonical: string): Promise<string> {
  return sha256Hex(`${prevHash}\n${canonical}`);
}

export async function buildAuditEntry(
  prev: { seq: number; hash: string },
  input: AuditLedgerInput,
): Promise<AuditLedgerEntry> {
  const body = {
    seq: prev.seq + 1, ts_ms: input.ts_ms ?? Date.now(), kind: input.kind,
    actor: input.actor, subject: input.subject, detail: input.detail ?? {},
  };
  return { ...body, prev_hash: prev.hash, entry_hash: await chainHash(prev.hash, canonicalAuditEntry(body)) };
}

export type ChainVerdict =
  | { ok: true; count: number; head_hash: string; last_seq: number | null }
  | { ok: false; index: number; error: "genesis_mismatch" | "seq_gap" | "prev_hash_mismatch" | "entry_hash_mismatch" | "malformed" };

/**
 * Walk a chain. `expectedGenesis` is the `prev_hash` the first entry must
 * carry (all-zero for a chain exported from its start).
 */
export async function verifyAuditChain(
  entries: readonly AuditLedgerEntry[],
  expectedGenesis: string = AUDIT_GENESIS,
): Promise<ChainVerdict> {
  let prevHash = expectedGenesis;
  let prevSeq: number | null = null;
  for (let index = 0; index < entries.length; index += 1) {
    const e = entries[index]!;
    if (!e || typeof e !== "object" || !Number.isSafeInteger(e.seq) || typeof e.entry_hash !== "string") {
      return { ok: false, index, error: "malformed" };
    }
    if (e.prev_hash !== prevHash) return { ok: false, index, error: index === 0 ? "genesis_mismatch" : "prev_hash_mismatch" };
    if (prevSeq === null ? e.seq < 1 : e.seq !== prevSeq + 1) return { ok: false, index, error: "seq_gap" };
    if ((await chainHash(e.prev_hash, canonicalAuditEntry(e))) !== e.entry_hash) return { ok: false, index, error: "entry_hash_mismatch" };
    prevHash = e.entry_hash;
    prevSeq = e.seq;
  }
  return { ok: true, count: entries.length, head_hash: prevHash, last_seq: prevSeq };
}

async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function signAuditManifest(secret: string, manifest: AuditManifest): Promise<SignedAuditManifest> {
  return { ...manifest, sig: await hmacHex(secret, MANIFEST_CONTEXT + stableStringify(manifest)) };
}

function entryLines(entries: readonly AuditLedgerEntry[]): string {
  return entries.map((e) => JSON.stringify({ type: "entry", ...e })).join("\n");
}

/** Render a signed NDJSON export for a contiguous slice of the chain. */
export async function renderAuditExport(
  secret: string,
  entries: readonly AuditLedgerEntry[],
  genesisPrevHash: string,
  nowMs = Date.now(),
): Promise<{ ndjson: string; manifest: SignedAuditManifest }> {
  const body = entryLines(entries);
  const last = entries.at(-1);
  const manifest = await signAuditManifest(secret, {
    v: 2, alg: "HMAC-SHA256", entry_count: entries.length,
    first_seq: entries[0]?.seq ?? null, last_seq: last?.seq ?? null,
    genesis_prev_hash: genesisPrevHash, head_hash: last?.entry_hash ?? genesisPrevHash,
    ndjson_sha256: await sha256Hex(body), created_at_ms: nowMs,
  });
  const ndjson = `${body}${body ? "\n" : ""}${JSON.stringify({ type: "manifest", ...manifest })}\n`;
  return { ndjson, manifest };
}

export type ExportVerdict = { ok: true; entries: AuditLedgerEntry[]; manifest: SignedAuditManifest } | { ok: false; error: string; index?: number };

/** Verify an NDJSON export end to end: manifest seal, digest, count, head, and chain. */
export async function verifyAuditExport(secret: string, ndjson: string): Promise<ExportVerdict> {
  const lines = ndjson.split("\n").filter((line) => line.length > 0);
  let parsed: Array<Record<string, unknown>>;
  try {
    parsed = lines.map((line) => JSON.parse(line) as Record<string, unknown>);
  } catch {
    return { ok: false, error: "malformed_ndjson" };
  }
  const manifestLine = parsed.at(-1);
  if (!manifestLine || manifestLine.type !== "manifest") return { ok: false, error: "manifest_missing" };
  const { type: _manifestType, sig, ...manifest } = manifestLine as Record<string, unknown> & { sig?: unknown };
  void _manifestType;
  const expectedSig = await hmacHex(secret, MANIFEST_CONTEXT + stableStringify(manifest));
  if (typeof sig !== "string" || !constantTimeEqual(sig, expectedSig)) return { ok: false, error: "manifest_signature" };
  const m = manifest as unknown as AuditManifest;
  const entries = parsed.slice(0, -1).map(({ type: _t, ...e }) => e as unknown as AuditLedgerEntry);
  if (parsed.slice(0, -1).some((line) => line.type !== "entry")) return { ok: false, error: "malformed_ndjson" };
  if ((await sha256Hex(entryLines(entries))) !== m.ndjson_sha256) return { ok: false, error: "ndjson_digest_mismatch" };
  if (entries.length !== m.entry_count) return { ok: false, error: "entry_count_mismatch" };
  const chain = await verifyAuditChain(entries, m.genesis_prev_hash);
  if (!chain.ok) return { ok: false, error: chain.error, index: chain.index };
  if (chain.head_hash !== m.head_hash || chain.last_seq !== m.last_seq) return { ok: false, error: "head_mismatch" };
  return { ok: true, entries, manifest: manifestLine as unknown as SignedAuditManifest };
}

// ---------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------

type LedgerHead = { seq: number; hash: string; first_seq: number; first_prev_hash: string };

type CheckpointDb = {
  prepare(query: string): { bind(...values: unknown[]): { run(): Promise<unknown> } };
};

type ArchiveBucket = { put(key: string, value: string, options?: { httpMetadata?: { contentType?: string } }): Promise<unknown> };

export type AuditLedgerEnv = { SESSION_SECRET?: string; DB?: unknown; AUDIT_ARCHIVE?: ArchiveBucket };

const entryKey = (seq: number) => `e:${String(seq).padStart(16, "0")}`;

export class AuditLedgerDO {
  private readonly state: DurableObjectState;
  private readonly env: AuditLedgerEnv;
  /** Serializes appends: hashing awaits WebCrypto, which does not hold the input gate. */
  private chain: Promise<unknown> = Promise.resolve();

  constructor(state: DurableObjectState, env: AuditLedgerEnv) {
    this.state = state;
    this.env = env;
  }

  private async head(): Promise<LedgerHead> {
    return (await this.state.storage.get<LedgerHead>("head"))
      ?? { seq: 0, hash: AUDIT_GENESIS, first_seq: 1, first_prev_hash: AUDIT_GENESIS };
  }

  append(input: AuditLedgerInput): Promise<AuditLedgerEntry> {
    const run = async (): Promise<AuditLedgerEntry> => {
      const head = await this.head();
      const entry = await buildAuditEntry(head, input);
      const next: LedgerHead = { ...head, seq: entry.seq, hash: entry.entry_hash };
      const writes: Record<string, unknown> = { [entryKey(entry.seq)]: entry, head: next };
      // Bounded retention: advance the anchor with the append, then drop the
      // oldest entry (a crash in between only retains one extra entry).
      const prune = entry.seq - head.first_seq + 1 > AUDIT_LEDGER_MAX_ENTRIES;
      if (prune) {
        const oldest = await this.state.storage.get<AuditLedgerEntry>(entryKey(head.first_seq));
        next.first_seq = head.first_seq + 1;
        next.first_prev_hash = oldest?.entry_hash ?? head.first_prev_hash;
      }
      await this.state.storage.put(writes);
      if (prune) await this.state.storage.delete(entryKey(head.first_seq));
      return entry;
    };
    const result = this.chain.then(run, run);
    this.chain = result.catch(() => undefined);
    return result;
  }

  async entries(fromSeq?: number, limit = AUDIT_EXPORT_MAX): Promise<{ entries: AuditLedgerEntry[]; genesis: string }> {
    const head = await this.head();
    const start = Math.max(head.first_seq, fromSeq ?? Math.max(head.first_seq, head.seq - limit + 1));
    const end = Math.min(head.seq, start + Math.min(limit, AUDIT_EXPORT_MAX) - 1);
    const out: AuditLedgerEntry[] = [];
    for (let seq = start; seq <= end; seq += 128) {
      const keys = Array.from({ length: Math.min(128, end - seq + 1) }, (_, i) => entryKey(seq + i));
      const got = await this.state.storage.get<AuditLedgerEntry>(keys);
      for (const key of keys) {
        const e = got.get(key);
        if (e) out.push(e);
      }
    }
    const genesis = out[0]?.prev_hash ?? (start === head.first_seq ? head.first_prev_hash : head.hash);
    return { entries: out, genesis };
  }

  private async checkpoint(manifest: SignedAuditManifest, ndjson: string, scope: string | null): Promise<string | null> {
    if (manifest.last_seq === null) return null;
    let r2Key: string | null = null;
    if (this.env.AUDIT_ARCHIVE) {
      r2Key = `audit/${scope === null ? "" : encodeURIComponent(scope) + "/"}${String(manifest.last_seq).padStart(16, "0")}-${manifest.head_hash.slice(0, 16)}.ndjson`;
      try {
        await this.env.AUDIT_ARCHIVE.put(r2Key, ndjson, { httpMetadata: { contentType: "application/x-ndjson" } });
      } catch {
        r2Key = null;
      }
    }
    const db = this.env.DB as CheckpointDb | undefined;
    if (db) {
      try {
        const values = [
          manifest.last_seq, manifest.genesis_prev_hash, manifest.head_hash, manifest.sig,
          manifest.entry_count, manifest.created_at_ms, r2Key,
        ];
        if (scope === null) {
          await db.prepare(
            `INSERT OR REPLACE INTO audit_chain_checkpoints (seq, prev_hash, entry_hash, manifest_sig, entry_count, created_at_ms, r2_key)
             VALUES (?, ?, ?, ?, ?, ?, ?)`,
          ).bind(...values).run();
        } else {
          await db.prepare(
            `INSERT OR REPLACE INTO audit_ledger_checkpoints (scope, seq, prev_hash, entry_hash, manifest_sig, entry_count, created_at_ms, r2_key)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          ).bind(scope, ...values).run();
        }
      } catch {
        /* D1 down: the DO chain stays authoritative; the next export checkpoints again. */
      }
    }
    return r2Key;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/append" && request.method === "POST") {
      const input = normalizeAuditInput(await request.json().catch(() => null));
      if (!input) return json({ error: "invalid_audit_entry" }, { status: 400 });
      const entry = await this.append(input);
      return json({ ok: true, seq: entry.seq, entry_hash: entry.entry_hash });
    }
    if (url.pathname === "/export" && request.method === "GET") {
      if (!this.env.SESSION_SECRET) return json({ error: "session_secret_unbound" }, { status: 503 });
      const fromRaw = url.searchParams.get("from_seq");
      const from = fromRaw && /^[0-9]{1,15}$/.test(fromRaw) ? Number(fromRaw) : undefined;
      const { entries, genesis } = await this.entries(from);
      const { ndjson, manifest } = await renderAuditExport(this.env.SESSION_SECRET, entries, genesis);
      const r2Key = fromRaw === null ? await this.checkpoint(manifest, ndjson, url.searchParams.get("scope")) : null;
      return new Response(ndjson, {
        headers: {
          "content-type": "application/x-ndjson",
          "cache-control": "no-store",
          "x-ownmesh-audit-head": manifest.head_hash,
          ...(r2Key ? { "x-ownmesh-audit-archive": r2Key } : {}),
        },
      });
    }
    return json({ error: "not_found" }, { status: 404 });
  }
}

export function auditLedgerScope(tenantId?: string): string {
  return tenantId === undefined ? "deployment" : `tenant:${tenantId}`;
}

/** Best-effort append from the Worker or another DO; never throws. */
export async function appendAuditLedger(
  env: { AUDIT_LEDGER?: DurableObjectNamespace },
  input: Omit<AuditLedgerInput, "ts_ms">,
  tenantId?: string,
): Promise<boolean> {
  if (!env.AUDIT_LEDGER) return false;
  try {
    const stub = env.AUDIT_LEDGER.get(env.AUDIT_LEDGER.idFromName(auditLedgerScope(tenantId)));
    const res = await stub.fetch(new Request("https://audit-ledger/append", {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(input),
    }));
    return res.ok;
  } catch {
    return false;
  }
}
