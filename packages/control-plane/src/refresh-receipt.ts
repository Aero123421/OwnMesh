import { base64UrlToBytes, bytesToBase64Url } from "./util.ts";

type ReceiptBinding = {
  old_refresh_token_hash: string;
  refresh_family: string;
  client_id: string;
  principal_id: string;
};

type Successor = { access_token: string; refresh_token: string };
type EncryptedReceipt = { ciphertext: string; iv: string };

const VERSION = "v2:";
const encoder = new TextEncoder();

async function deriveRefreshReceiptKey(refreshToken: string): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", encoder.encode(refreshToken), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: encoder.encode("ownmesh/refresh-receipt/v1") },
    ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"],
  );
}

function additionalData(binding: ReceiptBinding): Uint8Array<ArrayBuffer> {
  return new Uint8Array(encoder.encode(VERSION + JSON.stringify([
    binding.old_refresh_token_hash, binding.refresh_family, binding.client_id, binding.principal_id,
  ])));
}

export async function encryptRefreshReceipt(
  successor: Successor, refreshToken: string, binding: ReceiptBinding,
): Promise<EncryptedReceipt> {
  const key = await deriveRefreshReceiptKey(refreshToken);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: additionalData(binding) },
    key, encoder.encode(JSON.stringify(successor)),
  );
  return { ciphertext: VERSION + bytesToBase64Url(new Uint8Array(ciphertext)), iv: bytesToBase64Url(iv) };
}

export async function decryptRefreshReceipt(
  receipt: EncryptedReceipt, refreshToken: string, binding: ReceiptBinding,
): Promise<Successor | null> {
  if (!receipt.ciphertext.startsWith(VERSION)) return null;
  const iv = base64UrlToBytes(receipt.iv);
  const ciphertext = base64UrlToBytes(receipt.ciphertext.slice(VERSION.length));
  if (iv?.byteLength !== 12 || !ciphertext) return null;
  try {
    const key = await deriveRefreshReceiptKey(refreshToken);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: additionalData(binding) }, key, ciphertext,
    );
    const decoded: unknown = JSON.parse(new TextDecoder().decode(plaintext));
    if (decoded && typeof decoded === "object" &&
        "access_token" in decoded && typeof decoded.access_token === "string" &&
        "refresh_token" in decoded && typeof decoded.refresh_token === "string") {
      return { access_token: decoded.access_token, refresh_token: decoded.refresh_token };
    }
    return null;
  } catch {
    return null;
  }
}
