/**
 * Owner-registered outbound approval webhook targets (#389, migration 0026).
 *
 * The URL and secrets are stored only as AES-256-GCM ciphertexts. The key is
 * derived with HKDF-SHA256 from SESSION_SECRET (no new binding), and each
 * ciphertext's additional data binds it to its row id and column, so a stored
 * value cannot be swapped into another row or field.
 */
import type { SqlDatabase } from "./store.ts";
import { base64UrlToBytes, bytesToBase64Url } from "./util.ts";
import type { WebhookAdapter } from "./webhook-ssrf.ts";

export const MAX_NOTIFICATION_TARGETS = 8;

export type NotificationTargetRecord = {
  id: string;
  principal_id: string;
  adapter: WebhookAdapter;
  url_encrypted: string;
  secret_encrypted: string | null;
  secret_prev_encrypted: string | null;
  enabled: boolean;
  created_at: string;
  updated_at: string;
};

export interface NotificationTargetStore {
  list(principalId: string, opts?: { enabledOnly?: boolean }): Promise<NotificationTargetRecord[]>;
  /** False when the principal already has MAX_NOTIFICATION_TARGETS targets. */
  put(record: NotificationTargetRecord): Promise<boolean>;
  delete(principalId: string, id: string): Promise<boolean>;
  setEnabled(principalId: string, id: string, enabled: boolean, updatedAt: string): Promise<boolean>;
  /** Dual-key rotation: the old secret moves to secret_prev_encrypted. */
  rotateSecret(principalId: string, id: string, secretEncrypted: string, previousEncrypted: string | null, updatedAt: string): Promise<boolean>;
}

export type TargetField = "url" | "secret" | "secret_prev";

const keyCache = new Map<string, Promise<CryptoKey>>();

function targetKey(sessionSecret: string): Promise<CryptoKey> {
  let key = keyCache.get(sessionSecret);
  if (!key) {
    key = (async () => {
      const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(sessionSecret), "HKDF", false, ["deriveKey"]);
      return crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("ownmesh/notification-targets/v1") },
        material,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
    })();
    if (keyCache.size > 4) keyCache.clear();
    keyCache.set(sessionSecret, key);
  }
  return key;
}

function aad(targetId: string, field: TargetField): Uint8Array {
  return new TextEncoder().encode(`ownmesh.notification_target:${targetId}:${field}`);
}

/** `v1.<iv>.<ciphertext>` (base64url). */
export async function encryptTargetField(sessionSecret: string, targetId: string, field: TargetField, plaintext: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad(targetId, field) },
    await targetKey(sessionSecret),
    new TextEncoder().encode(plaintext),
  );
  return `v1.${bytesToBase64Url(iv)}.${bytesToBase64Url(new Uint8Array(ct))}`;
}

/** Null on any tamper, wrong key, or wrong row/field binding. */
export async function decryptTargetField(sessionSecret: string, targetId: string, field: TargetField, sealed: string): Promise<string | null> {
  const parts = sealed.split(".");
  if (parts.length !== 3) return null;
  const [version, ivB64, ctB64] = parts;
  const iv = ivB64 ? base64UrlToBytes(ivB64) : null;
  const ct = ctB64 ? base64UrlToBytes(ctB64) : null;
  if (version !== "v1" || !iv || iv.length !== 12 || !ct) return null;
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv as Uint8Array<ArrayBuffer>, additionalData: aad(targetId, field) },
      await targetKey(sessionSecret),
      ct as Uint8Array<ArrayBuffer>,
    );
    return new TextDecoder().decode(plain);
  } catch {
    return null;
  }
}

export class MemoryNotificationTargetStore implements NotificationTargetStore {
  readonly targets = new Map<string, NotificationTargetRecord>();

  async list(principalId: string, opts?: { enabledOnly?: boolean }): Promise<NotificationTargetRecord[]> {
    return [...this.targets.values()]
      .filter((t) => t.principal_id === principalId && (!opts?.enabledOnly || t.enabled))
      .sort((a, b) => a.created_at.localeCompare(b.created_at))
      .map((t) => ({ ...t }));
  }

  async put(record: NotificationTargetRecord): Promise<boolean> {
    if (!this.targets.has(record.id) && (await this.list(record.principal_id)).length >= MAX_NOTIFICATION_TARGETS) return false;
    this.targets.set(record.id, { ...record });
    return true;
  }

  async delete(principalId: string, id: string): Promise<boolean> {
    const target = this.targets.get(id);
    if (!target || target.principal_id !== principalId) return false;
    return this.targets.delete(id);
  }

  async setEnabled(principalId: string, id: string, enabled: boolean, updatedAt: string): Promise<boolean> {
    const target = this.targets.get(id);
    if (!target || target.principal_id !== principalId) return false;
    this.targets.set(id, { ...target, enabled, updated_at: updatedAt });
    return true;
  }

  async rotateSecret(principalId: string, id: string, secretEncrypted: string, previousEncrypted: string | null, updatedAt: string): Promise<boolean> {
    const target = this.targets.get(id);
    if (!target || target.principal_id !== principalId) return false;
    this.targets.set(id, { ...target, secret_encrypted: secretEncrypted, secret_prev_encrypted: previousEncrypted, updated_at: updatedAt });
    return true;
  }
}

function fromRow(row: Record<string, unknown>): NotificationTargetRecord {
  return {
    id: String(row.id),
    principal_id: String(row.principal_id),
    adapter: String(row.adapter) as WebhookAdapter,
    url_encrypted: String(row.url_encrypted),
    secret_encrypted: row.secret_encrypted == null ? null : String(row.secret_encrypted),
    secret_prev_encrypted: row.secret_prev_encrypted == null ? null : String(row.secret_prev_encrypted),
    enabled: Number(row.enabled) === 1,
    created_at: String(row.created_at),
    updated_at: String(row.updated_at),
  };
}

const COLUMNS = "id, principal_id, adapter, url_encrypted, secret_encrypted, secret_prev_encrypted, enabled, created_at, updated_at";

export class SqlNotificationTargetStore implements NotificationTargetStore {
  private readonly db: SqlDatabase;

  constructor(db: SqlDatabase) {
    this.db = db;
  }

  async list(principalId: string, opts?: { enabledOnly?: boolean }): Promise<NotificationTargetRecord[]> {
    const filter = opts?.enabledOnly ? " AND enabled = 1" : "";
    const { results } = await this.db
      .prepare(`SELECT ${COLUMNS} FROM notification_targets WHERE principal_id = ?${filter} ORDER BY created_at LIMIT ${MAX_NOTIFICATION_TARGETS}`)
      .bind(principalId)
      .all<Record<string, unknown>>();
    return results.map(fromRow);
  }

  async put(record: NotificationTargetRecord): Promise<boolean> {
    // Single statement: the per-principal cap is enforced atomically in SQL.
    const result = await this.db
      .prepare(
        `INSERT INTO notification_targets (${COLUMNS})
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
         WHERE (SELECT COUNT(*) FROM notification_targets WHERE principal_id = ?) < ?`,
      )
      .bind(
        record.id, record.principal_id, record.adapter, record.url_encrypted, record.secret_encrypted,
        record.secret_prev_encrypted, record.enabled ? 1 : 0, record.created_at, record.updated_at,
        record.principal_id, MAX_NOTIFICATION_TARGETS,
      )
      .run();
    return Number((result.meta as { changes?: number } | undefined)?.changes ?? 0) === 1;
  }

  async delete(principalId: string, id: string): Promise<boolean> {
    const result = await this.db
      .prepare("DELETE FROM notification_targets WHERE id = ? AND principal_id = ?")
      .bind(id, principalId)
      .run();
    return Number((result.meta as { changes?: number } | undefined)?.changes ?? 0) === 1;
  }

  async setEnabled(principalId: string, id: string, enabled: boolean, updatedAt: string): Promise<boolean> {
    const result = await this.db
      .prepare("UPDATE notification_targets SET enabled = ?, updated_at = ? WHERE id = ? AND principal_id = ?")
      .bind(enabled ? 1 : 0, updatedAt, id, principalId)
      .run();
    return Number((result.meta as { changes?: number } | undefined)?.changes ?? 0) === 1;
  }

  async rotateSecret(principalId: string, id: string, secretEncrypted: string, previousEncrypted: string | null, updatedAt: string): Promise<boolean> {
    const result = await this.db
      .prepare("UPDATE notification_targets SET secret_encrypted = ?, secret_prev_encrypted = ?, updated_at = ? WHERE id = ? AND principal_id = ?")
      .bind(secretEncrypted, previousEncrypted, updatedAt, id, principalId)
      .run();
    return Number((result.meta as { changes?: number } | undefined)?.changes ?? 0) === 1;
  }
}
