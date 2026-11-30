/**
 * Transfer v2 (#349 CP, #350, #351): 5-state machine, JoinToken, binary frame
 * window, Tier 0 candidates, Tier 2 opt-in descriptor, and copy UX helpers.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {
  copyLegacyArguments,
  DirectTokenLedger,
  encodeFrameHeader,
  FRAME_HEADER_BYTES,
  FRAME_MAX_DATA_BYTES,
  FRAME_MIN_DATA_BYTES,
  isSensitiveTransferPath,
  MAX_IN_FLIGHT_BYTES,
  newTransferV2,
  parseFrame,
  planR2Multipart,
  signJoinToken,
  TransferCreditWindow,
  transferProgressFields,
  transitionTransferV2,
  validateDirectCandidate,
  verifyJoinToken,
  type FrameHeader,
  type TransferV2Snapshot,
} from "./transfer-v2.ts";

const SECRET = "transfer-v2-test-secret";
const TOKEN = "A".repeat(43);

function step(s: TransferV2Snapshot, event: Parameters<typeof transitionTransferV2>[1]): TransferV2Snapshot {
  const result = transitionTransferV2(s, event);
  assert.ok(result.ok, `transition ${event.type} from ${s.state}`);
  return result.next;
}

test("5-state machine: happy path, single attempt counter, and terminal states are final", () => {
  let s = newTransferV2(10);
  assert.deepEqual([s.state, s.attempt], ["starting", 1]);
  s = step(s, { type: "connected" });
  s = step(s, { type: "progress", bytes_transferred: 4 });
  assert.deepEqual(transitionTransferV2(s, { type: "progress", bytes_transferred: 3 }), { ok: false, error: "invalid_progress" });
  assert.deepEqual(transitionTransferV2(s, { type: "complete" }), { ok: false, error: "incomplete_transfer" });
  s = step(s, { type: "reconnect" });
  assert.deepEqual([s.state, s.attempt, s.bytes_transferred], ["starting", 2, 0]);
  s = step(step(step(s, { type: "connected" }), { type: "progress", bytes_transferred: 10 }), { type: "complete" });
  assert.equal(s.state, "completed");
  for (const event of [{ type: "cancel" }, { type: "reconnect" }, { type: "fail", reason: "x" }] as const) {
    assert.deepEqual(transitionTransferV2(s, event), { ok: false, error: "invalid_transition" });
  }
  assert.equal(step(newTransferV2(1), { type: "cancel" }).state, "cancelled");
  assert.equal(step(newTransferV2(1), { type: "fail", reason: "peer_gone" }).failure_reason, "peer_gone");
  assert.deepEqual(transitionTransferV2(newTransferV2(1), { type: "complete" }), { ok: false, error: "invalid_transition" });
});

test("reconnects beyond the attempt budget fail the transfer", () => {
  let s = newTransferV2(1);
  for (let i = 0; i < 4; i += 1) s = step(s, { type: "reconnect" });
  assert.equal(s.attempt, 5);
  s = step(s, { type: "reconnect" });
  assert.deepEqual([s.state, s.failure_reason, s.attempt], ["failed", "attempts_exhausted", 5]);
});

test("JoinToken binds all five fields and rejects stale, expired, forged, and rebound tokens", async () => {
  const now = Date.now();
  const claims = { transfer_id: "tr_1", device_id: "dev_src", role: "source" as const, attempt: 2, exp_ms: now + 60_000 };
  const token = await signJoinToken(SECRET, claims, now);
  const expect = { transfer_id: "tr_1", device_id: "dev_src", role: "source" as const, attempt: 2, nowMs: now };
  assert.deepEqual(await verifyJoinToken(SECRET, token, expect), { ok: true, claims });
  assert.equal((await verifyJoinToken(SECRET, token, { ...expect, attempt: 3 })).ok, false);
  assert.deepEqual(await verifyJoinToken(SECRET, token, { ...expect, attempt: 3 }), { ok: false, error: "stale_attempt" });
  assert.deepEqual(await verifyJoinToken(SECRET, token, { ...expect, role: "destination" }), { ok: false, error: "binding_mismatch" });
  assert.deepEqual(await verifyJoinToken(SECRET, token, { ...expect, nowMs: now + 61_000 }), { ok: false, error: "expired" });
  assert.deepEqual(await verifyJoinToken("other-secret", token, expect), { ok: false, error: "bad_signature" });
  const [v, body, sig] = token.split(".");
  const tampered = Buffer.from(body!, "base64url").toString("utf8").replace("\n2\n", "\n3\n");
  assert.deepEqual(await verifyJoinToken(SECRET, `${v}.${Buffer.from(tampered).toString("base64url")}.${sig}`, { ...expect, attempt: 3 }), { ok: false, error: "bad_signature" });
  assert.deepEqual(await verifyJoinToken(SECRET, "garbage", expect), { ok: false, error: "malformed" });
  await assert.rejects(signJoinToken(SECRET, { ...claims, exp_ms: now + 10 * 60_000 }, now), /invalid_join_claims/);
});

function frame(header: FrameHeader, payloadBytes = header.length): Uint8Array {
  const out = new Uint8Array(FRAME_HEADER_BYTES + payloadBytes);
  out.set(encodeFrameHeader(header), 0);
  return out;
}

test("binary frame parser enforces the 256 KiB–1 MiB data size, final tail, and exact length", () => {
  const ok = parseFrame(frame({ kind: "data", attempt: 1, seq: 0, offset: 0, length: FRAME_MIN_DATA_BYTES }));
  assert.deepEqual(ok, { ok: true, header: { kind: "data", attempt: 1, seq: 0, offset: 0, length: FRAME_MIN_DATA_BYTES } });
  assert.deepEqual(parseFrame(frame({ kind: "data", attempt: 1, seq: 0, offset: 0, length: FRAME_MIN_DATA_BYTES - 1 })), { ok: false, error: "frame_size" });
  assert.deepEqual(parseFrame(frame({ kind: "data", attempt: 1, seq: 0, offset: 0, length: FRAME_MAX_DATA_BYTES + 1 })), { ok: false, error: "frame_size" });
  assert.equal(parseFrame(frame({ kind: "final", attempt: 1, seq: 0, offset: 0, length: 17 })).ok, true);
  assert.deepEqual(parseFrame(frame({ kind: "data", attempt: 1, seq: 0, offset: 0, length: FRAME_MIN_DATA_BYTES }, 10)), { ok: false, error: "length_mismatch" });
  assert.deepEqual(parseFrame(new Uint8Array(8)), { ok: false, error: "short_frame" });
  const bad = frame({ kind: "final", attempt: 1, seq: 0, offset: 0, length: 0 });
  bad[0] = 0;
  assert.deepEqual(parseFrame(bad), { ok: false, error: "bad_magic" });
});

test("credit window caps in-flight bytes at 8 MiB and requires ordered seq/offset per attempt", () => {
  const total = 12 * FRAME_MAX_DATA_BYTES;
  const window = new TransferCreditWindow(1, total);
  for (let seq = 0; seq < 8; seq += 1) {
    assert.equal(window.admit({ kind: "data", attempt: 1, seq, offset: seq * FRAME_MAX_DATA_BYTES, length: FRAME_MAX_DATA_BYTES }).ok, true);
  }
  assert.equal(window.bytesInFlight, MAX_IN_FLIGHT_BYTES);
  const next = { kind: "data" as const, attempt: 1, seq: 8, offset: 8 * FRAME_MAX_DATA_BYTES, length: FRAME_MAX_DATA_BYTES };
  assert.deepEqual(window.admit(next), { ok: false, error: "window_exceeded" });
  assert.equal(window.ack(MAX_IN_FLIGHT_BYTES + 1), false);
  assert.equal(window.ack(2 * FRAME_MAX_DATA_BYTES), true);
  assert.deepEqual(window.admit({ ...next, seq: 9 }), { ok: false, error: "seq_mismatch" });
  assert.deepEqual(window.admit({ ...next, offset: 0 }), { ok: false, error: "offset_mismatch" });
  assert.deepEqual(window.admit({ ...next, attempt: 2 }), { ok: false, error: "attempt_mismatch" });
  assert.equal(window.admit(next).ok, true);
  assert.deepEqual(window.admit({ kind: "final", attempt: 1, seq: 9, offset: 9 * FRAME_MAX_DATA_BYTES, length: 10 }), { ok: false, error: "overrun" });
  assert.throws(() => new TransferCreditWindow(1, total, MAX_IN_FLIGHT_BYTES + 1), /invalid_window/);
});

test("Tier 0 candidates accept only private/CGNAT/Tailscale IP literals with a short one-time token", () => {
  const now = Date.now();
  const base = { port: 41641, token: TOKEN, expires_at_ms: now + 30_000 };
  const ok = (kind: "lan" | "tailscale", address: string, extra = {}) =>
    validateDirectCandidate({ kind, address, ...base, ...extra }, { nowMs: now }).ok;
  assert.equal(ok("tailscale", "100.101.102.103"), true);
  assert.equal(ok("tailscale", "fd7a:115c:a1e0::1"), true);
  assert.equal(ok("tailscale", "100.128.0.1"), false);
  for (const lan of ["10.1.2.3", "172.16.5.4", "192.168.1.20", "fd00::5"]) assert.equal(ok("lan", lan), true, lan);
  for (const denied of ["8.8.8.8", "127.0.0.1", "169.254.169.254", "0.0.0.0", "::1", "fe80::1", "224.0.0.1", "nas.local", "100.64.0.1"]) {
    assert.equal(ok("lan", denied), false, denied);
  }
  assert.equal(ok("lan", "10.0.0.1", { port: 22 }), false);
  assert.equal(ok("lan", "10.0.0.1", { token: "short" }), false);
  assert.equal(ok("lan", "10.0.0.1", { expires_at_ms: now + 120_000 }), false);
  assert.equal(ok("lan", "10.0.0.1", { expires_at_ms: now - 1 }), false);
  const narrowed = { nowMs: now, lanCidrs: ["192.168.50.0/24", "8.8.8.0/24"] };
  assert.equal(validateDirectCandidate({ kind: "lan", address: "192.168.50.7", ...base }, narrowed).ok, true);
  assert.equal(validateDirectCandidate({ kind: "lan", address: "192.168.1.7", ...base }, narrowed).ok, false);
  assert.equal(validateDirectCandidate({ kind: "lan", address: "8.8.8.8", ...base }, narrowed).ok, false);
  const ledger = new DirectTokenLedger();
  assert.equal(ledger.consume(TOKEN, now + 1000, now), true);
  assert.equal(ledger.consume(TOKEN, now + 1000, now), false);
});

test("Tier 2 R2 multipart descriptor is opt-in: no bucket binding means no descriptor", async () => {
  assert.equal(await planR2Multipart({}, { transfer_id: "tr_1", attempt: 1, total_bytes: 100 }), null);
  const keys: string[] = [];
  const bucket = { async createMultipartUpload(key: string) { keys.push(key); return { key, uploadId: "upl_1" }; } };
  const d = await planR2Multipart({ TRANSFER_BUCKET: bucket }, { transfer_id: "tr_1", attempt: 2, total_bytes: 20 * 1024 * 1024, nowMs: 1000 });
  assert.deepEqual(d, { tier: 2, object_key: "transfers/tr_1/attempt-2", upload_id: "upl_1", part_size: 8 * 1024 * 1024, part_count: 3, expires_at_ms: 3_601_000 });
  assert.deepEqual(keys, ["transfers/tr_1/attempt-2"]);
});

test("sensitive-path hard deny matches any segment, any case, either separator", () => {
  for (const p of [".env", "app/.env.local", "certs/Server.PEM", "keys\\id.key", ".ssh/config", "home\\.AWS\\credentials", "a/.ssh"]) {
    assert.equal(isSensitiveTransferPath(p), true, p);
  }
  for (const p of ["src/env.ts", "docs/keynote.md", "out/a.bin", "pem/readme.txt"]) assert.equal(isSensitiveTransferPath(p), false, p);
});

test("sensitive-path hard deny survives Windows trailing dot/space and NTFS stream aliases", () => {
  for (const p of [
    "certs/server.pem.", "keys/id.key.", "keys/id.key ", ".ssh./id_rsa", ".aws./credentials", "keys/id.key:$DATA",
    ".env.:$DATA", "C:\\Users\\me\\.ssh \\id_rsa", "notes.txt:id.key", "C:.env", "keys\\ID.KEY . .",
  ]) {
    assert.equal(isSensitiveTransferPath(p), true, JSON.stringify(p));
    const denied = copyLegacyArguments("plan", { source_path: p, destination_path: "out/a.bin", idempotency_key: "k" });
    assert.equal(denied.ok === false && denied.code, "sensitive_path_denied", JSON.stringify(p));
  }
  for (const p of ["C:\\Users\\me\\docs\\a.txt", "out/report.key.txt", "data:stream/a.bin"]) assert.equal(isSensitiveTransferPath(p), false, p);
});

test("copy on_conflict maps fail→create-only, overwrite→CAS, rename→explicit unsupported", () => {
  const plan = { source_path: "in/a.bin", destination_path: "out/a.bin", idempotency_key: "k" };
  assert.deepEqual(copyLegacyArguments("plan", plan), { ok: true, args: plan });
  assert.deepEqual(copyLegacyArguments("plan", { ...plan, on_conflict: "fail" }), { ok: true, args: plan });
  const sha = "a".repeat(64);
  assert.deepEqual(copyLegacyArguments("plan", { ...plan, on_conflict: "overwrite", if_match_sha256: sha }), { ok: true, args: { ...plan, overwrite_expected_sha256: sha } });
  const missing = copyLegacyArguments("plan", { ...plan, on_conflict: "overwrite" });
  assert.equal(missing.ok === false && missing.field, "if_match_sha256");
  const rename = copyLegacyArguments("plan", { ...plan, on_conflict: "rename" });
  assert.equal(rename.ok === false && rename.code, "on_conflict_unsupported");
  const failWithSha = copyLegacyArguments("plan", { ...plan, if_match_sha256: sha });
  assert.equal(failWithSha.ok, false);
  assert.equal(copyLegacyArguments("plan", { ...plan, on_conflict: "fail", overwrite_expected_sha256: sha }).ok, false);
  // overwrite_expected_sha256 alone keeps its original CAS-overwrite meaning.
  assert.deepEqual(copyLegacyArguments("plan", { ...plan, overwrite_expected_sha256: sha }), { ok: true, args: { ...plan, overwrite_expected_sha256: sha } });
  const secret = copyLegacyArguments("plan", { ...plan, source_path: "proj/.env.production" });
  assert.equal(secret.ok === false && secret.code, "sensitive_path_denied");
  assert.equal(copyLegacyArguments("cancel", { transfer_id: "tr", on_conflict: "fail" }).ok, false);
});

test("progress fields are emitted only when known", () => {
  assert.deepEqual(transferProgressFields({ state: "ready", source_size_bytes: 50 }), { total_bytes: 50, bytes_transferred: 0, progress_pct: 0 });
  assert.deepEqual(transferProgressFields({ state: "sending", source_size_bytes: 50 }), { total_bytes: 50 });
  assert.deepEqual(transferProgressFields({ state: "completed", source_size_bytes: 50 }), { total_bytes: 50, bytes_transferred: 50, progress_pct: 100 });
  assert.deepEqual(transferProgressFields({ state: "planned" }), {});
});
