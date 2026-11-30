/**
 * Transfer v2 protocol primitives (#349 CP, #350, #351).
 *
 * Pure, storage-free building blocks shared by the transfer room and the MCP
 * surface:
 * - a 5-state machine (`starting` → `transferring` → `completed` | `failed` |
 *   `cancelled`) with one monotonic `attempt` counter;
 * - a 5-field HMAC-signed JoinToken (`transfer_id`, `device_id`, `role`,
 *   `attempt`, `exp_ms`) so a token minted for an earlier attempt never joins
 *   a later one;
 * - a fixed 24-byte binary frame header plus credit-window accounting held in
 *   memory only (zero DO storage writes per chunk);
 * - Tier 0 direct candidates restricted to private LAN / CGNAT / Tailscale IP
 *   literals with a short-lived one-time token (never a public address, DNS
 *   name, loopback, link-local, or metadata endpoint);
 * - an opt-in Tier 2 R2 multipart descriptor that exists only when a bucket
 *   binding is configured (the zero-config default needs no R2);
 * - `ownmesh_copy` argument translation: sensitive-path hard deny and the
 *   `on_conflict` contract.
 */
import { parseIpv6 } from "./webhook-ssrf.ts";
import { base64UrlToBytes, bytesToBase64Url } from "./util.ts";

// ---------------------------------------------------------------------------
// 5-state machine
// ---------------------------------------------------------------------------

export type TransferV2State = "starting" | "transferring" | "completed" | "failed" | "cancelled";

export const TRANSFER_V2_TERMINAL: ReadonlySet<TransferV2State> = new Set(["completed", "failed", "cancelled"]);
export const TRANSFER_V2_MAX_ATTEMPTS = 5;

export type TransferV2Snapshot = {
  state: TransferV2State;
  /** Starts at 1; bumps only on reconnect. JoinTokens bind the exact value. */
  attempt: number;
  bytes_transferred: number;
  total_bytes: number;
  failure_reason?: string;
};

export type TransferV2Event =
  | { type: "connected" }
  | { type: "progress"; bytes_transferred: number }
  | { type: "complete" }
  | { type: "fail"; reason: string }
  | { type: "cancel" }
  | { type: "reconnect" };

export type TransitionResult =
  | { ok: true; next: TransferV2Snapshot }
  | { ok: false; error: "invalid_transition" | "invalid_progress" | "incomplete_transfer" };

export function newTransferV2(totalBytes: number): TransferV2Snapshot {
  if (!Number.isSafeInteger(totalBytes) || totalBytes < 0) throw new Error("invalid_total_bytes");
  return { state: "starting", attempt: 1, bytes_transferred: 0, total_bytes: totalBytes };
}

export function transitionTransferV2(
  current: TransferV2Snapshot,
  event: TransferV2Event,
  maxAttempts = TRANSFER_V2_MAX_ATTEMPTS,
): TransitionResult {
  if (TRANSFER_V2_TERMINAL.has(current.state)) return { ok: false, error: "invalid_transition" };
  const live = current.state === "starting" || current.state === "transferring";
  switch (event.type) {
    case "connected":
      return current.state === "starting"
        ? { ok: true, next: { ...current, state: "transferring" } }
        : { ok: false, error: "invalid_transition" };
    case "progress": {
      if (current.state !== "transferring") return { ok: false, error: "invalid_transition" };
      const bytes = event.bytes_transferred;
      if (!Number.isSafeInteger(bytes) || bytes < current.bytes_transferred || bytes > current.total_bytes) {
        return { ok: false, error: "invalid_progress" };
      }
      return { ok: true, next: { ...current, bytes_transferred: bytes } };
    }
    case "complete":
      if (current.state !== "transferring") return { ok: false, error: "invalid_transition" };
      if (current.bytes_transferred !== current.total_bytes) return { ok: false, error: "incomplete_transfer" };
      return { ok: true, next: { ...current, state: "completed" } };
    case "fail":
      return live
        ? { ok: true, next: { ...current, state: "failed", failure_reason: event.reason.slice(0, 64) } }
        : { ok: false, error: "invalid_transition" };
    case "cancel":
      return live ? { ok: true, next: { ...current, state: "cancelled" } } : { ok: false, error: "invalid_transition" };
    case "reconnect": {
      if (!live) return { ok: false, error: "invalid_transition" };
      const attempt = current.attempt + 1;
      if (attempt > maxAttempts) {
        return { ok: true, next: { ...current, state: "failed", failure_reason: "attempts_exhausted" } };
      }
      // A new attempt restarts the byte stream: credits and offsets are per attempt.
      return { ok: true, next: { ...current, state: "starting", attempt, bytes_transferred: 0 } };
    }
  }
}

// ---------------------------------------------------------------------------
// JoinToken (5 signed fields)
// ---------------------------------------------------------------------------

export type JoinRole = "source" | "destination";

export type JoinTokenClaims = {
  transfer_id: string;
  device_id: string;
  role: JoinRole;
  attempt: number;
  exp_ms: number;
};

/** JoinTokens are short-lived: a reconnect mints a fresh token for the new attempt. */
export const JOIN_TOKEN_MAX_TTL_MS = 120_000;
const JOIN_TOKEN_CONTEXT = "ownmesh.transfer.join/v2";
const ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

function canonicalJoin(claims: JoinTokenClaims): string {
  return [JOIN_TOKEN_CONTEXT, claims.transfer_id, claims.device_id, claims.role, String(claims.attempt), String(claims.exp_ms)].join("\n");
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

function validJoinClaims(claims: JoinTokenClaims): boolean {
  return ID_PATTERN.test(claims.transfer_id) && ID_PATTERN.test(claims.device_id)
    && (claims.role === "source" || claims.role === "destination")
    && Number.isSafeInteger(claims.attempt) && claims.attempt >= 1 && claims.attempt <= TRANSFER_V2_MAX_ATTEMPTS
    && Number.isSafeInteger(claims.exp_ms) && claims.exp_ms > 0;
}

export async function signJoinToken(secret: string, claims: JoinTokenClaims, nowMs = Date.now()): Promise<string> {
  if (!secret) throw new Error("secret_required");
  if (!validJoinClaims(claims) || claims.exp_ms <= nowMs || claims.exp_ms > nowMs + JOIN_TOKEN_MAX_TTL_MS) {
    throw new Error("invalid_join_claims");
  }
  const payload = canonicalJoin(claims);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(secret), new TextEncoder().encode(payload)));
  return `v2.${bytesToBase64Url(new TextEncoder().encode(payload))}.${bytesToBase64Url(sig)}`;
}

export type JoinExpectation = { transfer_id: string; device_id: string; role: JoinRole; attempt: number; nowMs?: number };

export type JoinVerdict =
  | { ok: true; claims: JoinTokenClaims }
  | { ok: false; error: "malformed" | "bad_signature" | "expired" | "binding_mismatch" | "stale_attempt" };

export async function verifyJoinToken(secret: string, token: string, expect: JoinExpectation): Promise<JoinVerdict> {
  const parts = typeof token === "string" ? token.split(".") : [];
  if (!secret || parts.length !== 3 || parts[0] !== "v2") return { ok: false, error: "malformed" };
  const body = base64UrlToBytes(parts[1]!);
  const sig = base64UrlToBytes(parts[2]!);
  if (!body || !sig) return { ok: false, error: "malformed" };
  const valid = await crypto.subtle.verify("HMAC", await hmacKey(secret), sig, body);
  if (!valid) return { ok: false, error: "bad_signature" };
  const fields = new TextDecoder().decode(body).split("\n");
  if (fields.length !== 6 || fields[0] !== JOIN_TOKEN_CONTEXT) return { ok: false, error: "malformed" };
  const claims: JoinTokenClaims = {
    transfer_id: fields[1]!, device_id: fields[2]!, role: fields[3] as JoinRole,
    attempt: Number(fields[4]), exp_ms: Number(fields[5]),
  };
  if (!validJoinClaims(claims) || canonicalJoin(claims) !== fields.join("\n")) return { ok: false, error: "malformed" };
  const now = expect.nowMs ?? Date.now();
  if (claims.exp_ms <= now) return { ok: false, error: "expired" };
  if (claims.transfer_id !== expect.transfer_id || claims.device_id !== expect.device_id || claims.role !== expect.role) {
    return { ok: false, error: "binding_mismatch" };
  }
  if (claims.attempt !== expect.attempt) return { ok: false, error: "stale_attempt" };
  return { ok: true, claims };
}

// ---------------------------------------------------------------------------
// Binary frames + credit window
// ---------------------------------------------------------------------------

export const FRAME_HEADER_BYTES = 24;
export const FRAME_MIN_DATA_BYTES = 256 * 1024;
export const FRAME_MAX_DATA_BYTES = 1024 * 1024;
export const MAX_IN_FLIGHT_BYTES = 8 * 1024 * 1024;
const FRAME_MAGIC = 0x4f; // "O"
const FRAME_VERSION = 2;

/** `data` frames carry 256 KiB–1 MiB; only the single `final` frame may be shorter. */
export type FrameKind = "data" | "final";

export type FrameHeader = { kind: FrameKind; attempt: number; seq: number; offset: number; length: number };

export type FrameParse =
  | { ok: true; header: FrameHeader }
  | { ok: false; error: "short_frame" | "bad_magic" | "bad_kind" | "bad_flags" | "length_mismatch" | "frame_size" | "bad_offset" };

export function encodeFrameHeader(header: FrameHeader): Uint8Array {
  const out = new Uint8Array(FRAME_HEADER_BYTES);
  const view = new DataView(out.buffer);
  view.setUint8(0, FRAME_MAGIC);
  view.setUint8(1, FRAME_VERSION);
  view.setUint8(2, header.kind === "data" ? 1 : 2);
  view.setUint8(3, 0);
  view.setUint32(4, header.attempt);
  view.setUint32(8, header.seq);
  view.setBigUint64(12, BigInt(header.offset));
  view.setUint32(20, header.length);
  return out;
}

/** Parse and validate one complete binary frame (header + payload). */
export function parseFrame(frame: Uint8Array): FrameParse {
  if (frame.byteLength < FRAME_HEADER_BYTES) return { ok: false, error: "short_frame" };
  const view = new DataView(frame.buffer, frame.byteOffset, FRAME_HEADER_BYTES);
  if (view.getUint8(0) !== FRAME_MAGIC || view.getUint8(1) !== FRAME_VERSION) return { ok: false, error: "bad_magic" };
  const kindByte = view.getUint8(2);
  if (kindByte !== 1 && kindByte !== 2) return { ok: false, error: "bad_kind" };
  if (view.getUint8(3) !== 0) return { ok: false, error: "bad_flags" };
  const offset = view.getBigUint64(12);
  if (offset > BigInt(Number.MAX_SAFE_INTEGER)) return { ok: false, error: "bad_offset" };
  const length = view.getUint32(20);
  if (length !== frame.byteLength - FRAME_HEADER_BYTES) return { ok: false, error: "length_mismatch" };
  const kind: FrameKind = kindByte === 1 ? "data" : "final";
  const sized = kind === "data"
    ? length >= FRAME_MIN_DATA_BYTES && length <= FRAME_MAX_DATA_BYTES
    : length <= FRAME_MAX_DATA_BYTES;
  if (!sized) return { ok: false, error: "frame_size" };
  return { ok: true, header: { kind, attempt: view.getUint32(4), seq: view.getUint32(8), offset: Number(offset), length } };
}

export type WindowAdmit =
  | { ok: true; in_flight: number; done: boolean }
  | { ok: false; error: "attempt_mismatch" | "seq_mismatch" | "offset_mismatch" | "window_exceeded" | "after_final" | "overrun" };

/**
 * Credit window for one attempt. Pure in-memory accounting: nothing here
 * touches Durable Object storage, so relaying a chunk costs zero storage writes.
 */
export class TransferCreditWindow {
  readonly attempt: number;
  readonly totalBytes: number;
  readonly maxInFlight: number;
  private nextSeq = 0;
  private nextOffset = 0;
  private inFlight = 0;
  private finished = false;

  constructor(attempt: number, totalBytes: number, maxInFlight = MAX_IN_FLIGHT_BYTES) {
    if (maxInFlight > MAX_IN_FLIGHT_BYTES || maxInFlight < FRAME_MAX_DATA_BYTES) throw new Error("invalid_window");
    this.attempt = attempt;
    this.totalBytes = totalBytes;
    this.maxInFlight = maxInFlight;
  }

  get bytesInFlight(): number {
    return this.inFlight;
  }

  admit(header: FrameHeader): WindowAdmit {
    if (this.finished) return { ok: false, error: "after_final" };
    if (header.attempt !== this.attempt) return { ok: false, error: "attempt_mismatch" };
    if (header.seq !== this.nextSeq) return { ok: false, error: "seq_mismatch" };
    if (header.offset !== this.nextOffset) return { ok: false, error: "offset_mismatch" };
    if (this.inFlight + header.length > this.maxInFlight) return { ok: false, error: "window_exceeded" };
    const end = this.nextOffset + header.length;
    if (end > this.totalBytes || (header.kind === "final" && end !== this.totalBytes)) return { ok: false, error: "overrun" };
    this.nextSeq += 1;
    this.nextOffset = end;
    this.inFlight += header.length;
    if (header.kind === "final") this.finished = true;
    return { ok: true, in_flight: this.inFlight, done: this.finished };
  }

  /** Receiver credit: release acknowledged bytes (never more than in flight). */
  ack(bytes: number): boolean {
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > this.inFlight) return false;
    this.inFlight -= bytes;
    return true;
  }
}

// ---------------------------------------------------------------------------
// Tier 0 direct LAN / Tailscale candidates
// ---------------------------------------------------------------------------

export type DirectCandidate = {
  kind: "lan" | "tailscale";
  address: string;
  port: number;
  token: string;
  expires_at_ms: number;
};

export const DIRECT_TOKEN_MAX_TTL_MS = 60_000;

type Cidr = { v: 4; base: number; bits: number } | { v: 6; words: number[]; bits: number };

function ipv4ToInt(address: string): number | null {
  const parts = address.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

function inCidr(address: string, cidr: Cidr): boolean {
  if (cidr.v === 4) {
    const ip = ipv4ToInt(address);
    if (ip === null) return false;
    const size = 2 ** (32 - cidr.bits);
    return Math.floor(ip / size) === Math.floor(cidr.base / size);
  }
  const words = address.includes(":") ? parseIpv6(address) : null;
  if (!words) return false;
  let remaining = cidr.bits;
  for (let i = 0; i < 8 && remaining > 0; i += 1) {
    const take = Math.min(16, remaining);
    const mask = (0xffff << (16 - take)) & 0xffff;
    if ((words[i]! & mask) !== (cidr.words[i]! & mask)) return false;
    remaining -= take;
  }
  return true;
}

export function parseCidr(raw: string): Cidr | null {
  const [addr, bitsRaw] = raw.trim().split("/");
  if (!addr || bitsRaw === undefined || !/^[0-9]{1,3}$/.test(bitsRaw)) return null;
  const bits = Number(bitsRaw);
  const v4 = ipv4ToInt(addr);
  if (v4 !== null) return bits <= 32 ? { v: 4, base: v4, bits } : null;
  const words = addr.includes(":") ? parseIpv6(addr) : null;
  return words && bits <= 128 ? { v: 6, words, bits } : null;
}

const TAILSCALE_RANGES = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"].map((c) => parseCidr(c)!);
const LAN_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"].map((c) => parseCidr(c)!);

/** A configured LAN CIDR is usable only when it lies wholly inside a private range. */
function privateCidr(cidr: Cidr): boolean {
  return LAN_RANGES.some((range) => range.v === cidr.v && range.bits <= cidr.bits
    && inCidr(cidr.v === 4 ? intToIpv4(cidr.base) : cidr.words.map((w) => w.toString(16)).join(":"), range));
}

function intToIpv4(value: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(value / 2 ** shift) % 256).join(".");
}

export type CandidateVerdict = { ok: true } | { ok: false; error: string };

/**
 * Explicit allowlist: an IP literal (never a DNS name) inside a private LAN,
 * CGNAT/Tailscale, or operator-configured private LAN CIDR. Everything else —
 * public, loopback, link-local/metadata, unspecified, multicast — is refused.
 */
export function validateDirectCandidate(
  candidate: DirectCandidate,
  opts: { nowMs?: number; lanCidrs?: readonly string[] } = {},
): CandidateVerdict {
  const now = opts.nowMs ?? Date.now();
  const address = typeof candidate.address === "string" ? candidate.address.trim().toLowerCase().replace(/^\[|\]$/g, "") : "";
  if (!address || /[^0-9a-f.:]/.test(address)) return { ok: false, error: "address_not_ip_literal" };
  if (!Number.isInteger(candidate.port) || candidate.port < 1024 || candidate.port > 65535) return { ok: false, error: "invalid_port" };
  if (typeof candidate.token !== "string" || !/^[A-Za-z0-9_-]{22,128}$/.test(candidate.token)) return { ok: false, error: "invalid_token" };
  if (!Number.isSafeInteger(candidate.expires_at_ms) || candidate.expires_at_ms <= now
    || candidate.expires_at_ms > now + DIRECT_TOKEN_MAX_TTL_MS) return { ok: false, error: "token_lifetime" };
  if (candidate.kind === "tailscale") {
    return TAILSCALE_RANGES.some((range) => inCidr(address, range)) ? { ok: true } : { ok: false, error: "not_tailscale_address" };
  }
  if (candidate.kind !== "lan") return { ok: false, error: "invalid_kind" };
  const configured = (opts.lanCidrs ?? []).map(parseCidr).filter((c): c is Cidr => c !== null && privateCidr(c));
  const ranges = configured.length > 0 ? configured : LAN_RANGES;
  return ranges.some((range) => inCidr(address, range)) ? { ok: true } : { ok: false, error: "not_private_lan_address" };
}

/** One-time consumption of direct-connection tokens (bounded, in memory). */
export class DirectTokenLedger {
  private readonly seen = new Map<string, number>();
  private readonly cap: number;
  constructor(cap = 4096) {
    this.cap = cap;
  }

  consume(token: string, expiresAtMs: number, nowMs = Date.now()): boolean {
    for (const [key, exp] of this.seen) if (exp <= nowMs) this.seen.delete(key);
    if (expiresAtMs <= nowMs || this.seen.has(token) || this.seen.size >= this.cap) return false;
    this.seen.set(token, expiresAtMs);
    return true;
  }
}

// ---------------------------------------------------------------------------
// Tier 2: opt-in R2 multipart descriptor
// ---------------------------------------------------------------------------

export type MultipartBucket = {
  createMultipartUpload(key: string, options?: { customMetadata?: Record<string, string> }): Promise<{ key: string; uploadId: string }>;
};

export type R2MultipartDescriptor = {
  tier: 2;
  object_key: string;
  upload_id: string;
  part_size: number;
  part_count: number;
  expires_at_ms: number;
};

export const R2_PART_BYTES = 8 * 1024 * 1024;
const R2_MAX_PARTS = 10_000;

/** Returns null unless `TRANSFER_BUCKET` is bound: zero-config deployments never need R2. */
export async function planR2Multipart(
  env: { TRANSFER_BUCKET?: MultipartBucket },
  input: { transfer_id: string; attempt: number; total_bytes: number; nowMs?: number },
): Promise<R2MultipartDescriptor | null> {
  if (!env.TRANSFER_BUCKET) return null;
  if (!ID_PATTERN.test(input.transfer_id) || !Number.isSafeInteger(input.total_bytes) || input.total_bytes <= 0) {
    throw new Error("invalid_multipart_input");
  }
  const partCount = Math.ceil(input.total_bytes / R2_PART_BYTES);
  if (partCount > R2_MAX_PARTS) throw new Error("transfer_too_large_for_multipart");
  const key = `transfers/${input.transfer_id}/attempt-${input.attempt}`;
  const upload = await env.TRANSFER_BUCKET.createMultipartUpload(key, { customMetadata: { transfer_id: input.transfer_id } });
  return {
    tier: 2, object_key: upload.key, upload_id: upload.uploadId, part_size: R2_PART_BYTES,
    part_count: partCount, expires_at_ms: (input.nowMs ?? Date.now()) + 3_600_000,
  };
}

// ---------------------------------------------------------------------------
// ownmesh_copy UX: sensitive paths, on_conflict, progress
// ---------------------------------------------------------------------------

/** Hard deny: `.env*`, `*.pem`, `*.key`, and anything under `.ssh/` or `.aws/` (any segment, any case). */
export function isSensitiveTransferPath(path: unknown): boolean {
  if (typeof path !== "string") return false;
  // Windows resolves `id.key.`, `id.key `, and `id.key:$DATA` (an NTFS stream)
  // to `id.key`, so every `:`-part is checked with trailing dots/spaces removed.
  return path.split(/[\\/]+/).some((raw) => raw.split(":").some((part) => {
    const segment = part.trim().replace(/[. ]+$/, "").toLowerCase();
    return segment.startsWith(".env") || segment.endsWith(".pem") || segment.endsWith(".key")
      || segment === ".ssh" || segment === ".aws";
  }));
}

export type CopyArgsResult =
  | { ok: true; args: Record<string, unknown> }
  | { ok: false; code: string; field: string; reason: string };

const SHA256_HEX = /^[a-f0-9]{64}$/;

/**
 * Translate v2 `ownmesh_copy` conflict arguments to the legacy transfer plan.
 * `fail` (default) is create-only; `overwrite` is a compare-and-swap on the
 * destination's current SHA-256. `rename` has no device-side support yet, so
 * it is refused rather than silently degraded.
 */
export function copyLegacyArguments(action: string, args: Record<string, unknown>): CopyArgsResult {
  const { on_conflict: onConflictRaw, if_match_sha256: ifMatch, ...rest } = args;
  if (action !== "plan") {
    if (onConflictRaw !== undefined || ifMatch !== undefined) {
      return { ok: false, code: "invalid_argument", field: onConflictRaw !== undefined ? "on_conflict" : "if_match_sha256", reason: "only valid for action=plan" };
    }
    return { ok: true, args: rest };
  }
  for (const field of ["source_path", "destination_path"] as const) {
    if (isSensitiveTransferPath(rest[field])) {
      return { ok: false, code: "sensitive_path_denied", field, reason: "credential and key material paths are never copied" };
    }
  }
  // Back-compat: `overwrite_expected_sha256` alone has always meant a CAS overwrite.
  const implied = onConflictRaw === undefined && ifMatch === undefined && rest.overwrite_expected_sha256 !== undefined;
  if (implied) return { ok: true, args: rest };
  const onConflict = onConflictRaw === undefined ? "fail" : onConflictRaw;
  if (onConflict === "rename") {
    return { ok: false, code: "on_conflict_unsupported", field: "on_conflict", reason: "rename is not supported by device agents yet; use fail or overwrite" };
  }
  if (onConflict === "fail") {
    if (ifMatch !== undefined || rest.overwrite_expected_sha256 !== undefined) {
      return { ok: false, code: "invalid_argument", field: "if_match_sha256", reason: "on_conflict=fail is create-only; use on_conflict=overwrite with if_match_sha256" };
    }
    return { ok: true, args: rest };
  }
  if (onConflict !== "overwrite") return { ok: false, code: "invalid_argument", field: "on_conflict", reason: "on_conflict must be fail, rename, or overwrite" };
  if (typeof ifMatch !== "string" || !SHA256_HEX.test(ifMatch)) {
    return { ok: false, code: "invalid_argument", field: "if_match_sha256", reason: "overwrite requires if_match_sha256 (64 lowercase hex)" };
  }
  if (rest.overwrite_expected_sha256 !== undefined && rest.overwrite_expected_sha256 !== ifMatch) {
    return { ok: false, code: "invalid_argument", field: "overwrite_expected_sha256", reason: "conflicts with if_match_sha256" };
  }
  return { ok: true, args: { ...rest, overwrite_expected_sha256: ifMatch } };
}

const PRE_SEND_STATES = new Set(["planned", "source_preflight", "source_final_preflight", "destination_preflight", "ready"]);
const DELIVERED_STATES = new Set(["completed", "source_cleanup"]);

/**
 * Progress fields for a public transfer view. Only values the control plane
 * actually knows are emitted: bytes in flight during `sending` are tracked on
 * the data plane, so that state reports `total_bytes` alone.
 */
export function transferProgressFields(meta: { state: string; source_size_bytes?: number }): {
  total_bytes?: number;
  bytes_transferred?: number;
  progress_pct?: number;
} {
  const total = Number.isSafeInteger(meta.source_size_bytes) && meta.source_size_bytes! >= 0 ? meta.source_size_bytes! : undefined;
  if (total === undefined) return {};
  if (DELIVERED_STATES.has(meta.state)) return { total_bytes: total, bytes_transferred: total, progress_pct: 100 };
  if (PRE_SEND_STATES.has(meta.state)) return { total_bytes: total, bytes_transferred: 0, progress_pct: 0 };
  return { total_bytes: total };
}
