import assert from "node:assert/strict";
import test from "node:test";
import { decryptRefreshReceipt, encryptRefreshReceipt } from "./refresh-receipt.ts";
import { base64UrlToBytes, sha256Hex } from "./util.ts";

const refresh = "synthetic refresh credential for unit tests";
const successor = { access_token: "next access credential", refresh_token: "next refresh credential" };

async function binding() {
  return {
    old_refresh_token_hash: await sha256Hex(refresh), refresh_family: "test-family",
    client_id: "test-client", principal_id: "test-principal",
  };
}

test("receipt encryption is separated from the D1 lookup hash", async () => {
  const metadata = await binding();
  const encrypted = await encryptRefreshReceipt(successor, refresh, metadata);
  assert.deepEqual(await decryptRefreshReceipt(encrypted, refresh, metadata), successor);

  const marker = "v2:";
  assert.ok(encrypted.ciphertext.startsWith(marker));
  const ciphertext = base64UrlToBytes(encrypted.ciphertext.slice(marker.length));
  const iv = base64UrlToBytes(encrypted.iv);
  assert.ok(ciphertext && iv);
  const storedHash = Uint8Array.from(Buffer.from(metadata.old_refresh_token_hash, "hex"));
  const wrongKey = await crypto.subtle.importKey("raw", storedHash, "AES-GCM", false, ["decrypt"]);
  const additionalData = new TextEncoder().encode(marker + JSON.stringify([
    metadata.old_refresh_token_hash, metadata.refresh_family, metadata.client_id, metadata.principal_id,
  ]));
  await assert.rejects(crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData }, wrongKey, ciphertext), { name: "OperationError" });
  assert.equal(await decryptRefreshReceipt(encrypted, metadata.old_refresh_token_hash, metadata), null);
});

test("receipt rejects changed row bindings and unversioned ciphertext", async () => {
  const metadata = await binding();
  const encrypted = await encryptRefreshReceipt(successor, refresh, metadata);
  for (const field of ["client_id", "principal_id", "refresh_family", "old_refresh_token_hash"] as const) {
    assert.equal(await decryptRefreshReceipt(encrypted, refresh, { ...metadata, [field]: "different" }), null, field);
  }
  assert.equal(await decryptRefreshReceipt({ ...encrypted, ciphertext: encrypted.ciphertext.slice(3) }, refresh, metadata), null);
});
