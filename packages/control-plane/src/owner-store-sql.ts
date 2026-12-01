import {
  MAX_OWNER_CHALLENGES,
  MAX_OWNER_PASSKEYS,
  MAX_OWNER_PUSH_SUBSCRIPTIONS,
  MAX_OWNER_SESSIONS,
  PUSH_FAILURE_LIMIT,
  type NewOwnerSession,
  type OwnerAuthChallenge,
  type OwnerAuthStore,
  type OwnerChallengeKind,
  type OwnerPasskeyRecord,
  type OwnerPushSubscription,
  type OwnerSessionRecord,
  type PushDeliveryOutcome,
  type RecoveryRedemption,
} from "./owner-store.ts";
import type { SqlDatabase, SqlStatement } from "./store.ts";
import { nowIso } from "./util.ts";

type PasskeyRow = {
  credential_id: string;
  principal_id: string;
  webauthn_user_id: string;
  rp_id: string;
  label: string;
  public_key: ArrayBuffer | Uint8Array;
  counter: number;
  transports_json: string;
  device_type: OwnerPasskeyRecord["device_type"];
  backed_up: number;
  created_at: string;
  last_used_at: string | null;
};

type SessionRow = Omit<OwnerSessionRecord, "expires_at"> & { expires_at: string };

type PushRow = Omit<OwnerPushSubscription, "last_success_at"> & { last_success_at: string | null };

const PASSKEY_COLUMNS = `credential_id, principal_id, webauthn_user_id, rp_id, label, public_key, counter,
  transports_json, device_type, backed_up, created_at, last_used_at`;
const SESSION_COLUMNS = `s.id, s.principal_id, s.credential_id, s.session_epoch, s.user_agent_hint,
  s.created_at, s.last_seen_at, s.expires_at`;
const LIVE_SESSION_JOIN = `FROM owner_sessions s
  JOIN principals p ON p.id = s.principal_id AND p.session_epoch = s.session_epoch
  JOIN owner_passkeys k ON k.credential_id = s.credential_id AND k.principal_id = s.principal_id
  WHERE s.revoked_at IS NULL AND s.expires_at > ?`;
const RECOVERY_CONSUMED = `EXISTS (SELECT 1 FROM owner_recovery_codes WHERE id = ? AND consumed_by = ?)`;

function passkeyFromRow(row: PasskeyRow): OwnerPasskeyRecord {
  let transports: string[] = [];
  try {
    const parsed: unknown = JSON.parse(row.transports_json);
    if (Array.isArray(parsed)) transports = parsed.filter((item): item is string => typeof item === "string");
  } catch {
    transports = [];
  }
  return {
    credential_id: row.credential_id,
    principal_id: row.principal_id,
    webauthn_user_id: row.webauthn_user_id,
    rp_id: row.rp_id,
    label: row.label,
    public_key: row.public_key instanceof Uint8Array ? row.public_key.slice() : new Uint8Array(row.public_key),
    counter: row.counter,
    transports,
    device_type: row.device_type,
    backed_up: Boolean(row.backed_up),
    created_at: row.created_at,
    last_used_at: row.last_used_at ?? undefined,
  };
}

function sessionFromRow(row: SessionRow): OwnerSessionRecord {
  return { ...row, session_epoch: Number(row.session_epoch), expires_at: Date.parse(row.expires_at) };
}

function changes(result: unknown): number {
  const meta = (result as { meta?: { changes?: unknown } } | null)?.meta;
  return Number(meta?.changes ?? 0);
}

/** D1 implementation of `OwnerAuthStore`. Multi-row steps run in one `db.batch`. */
export class SqlOwnerStore implements OwnerAuthStore {
  readonly #db: SqlDatabase;

  constructor(db: SqlDatabase) {
    this.#db = db;
  }

  #sql(query: string, ...values: unknown[]): SqlStatement {
    return this.#db.prepare(query).bind(...values);
  }

  async #batch(statements: SqlStatement[]): Promise<unknown[]> {
    if (!this.#db.batch) throw new Error("SqlOwnerStore requires db.batch");
    return this.#db.batch(statements);
  }

  #insertPasskey(passkey: OwnerPasskeyRecord, guard: string, ...guardValues: unknown[]): SqlStatement {
    return this.#sql(
      `INSERT INTO owner_passkeys (${PASSKEY_COLUMNS})
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL WHERE ${guard}`,
      passkey.credential_id,
      passkey.principal_id,
      passkey.webauthn_user_id,
      passkey.rp_id,
      passkey.label,
      passkey.public_key.slice().buffer,
      passkey.counter,
      JSON.stringify(passkey.transports),
      passkey.device_type,
      passkey.backed_up ? 1 : 0,
      passkey.created_at,
      ...guardValues,
    );
  }

  #insertSession(session: NewOwnerSession, guard = "1", ...guardValues: unknown[]): SqlStatement {
    return this.#sql(
      `INSERT INTO owner_sessions
       (id, principal_id, credential_id, session_epoch, user_agent_hint, created_at, last_seen_at, expires_at)
       SELECT ?, p.id, k.credential_id, p.session_epoch, ?, ?, ?, ?
       FROM principals p JOIN owner_passkeys k ON k.principal_id = p.id AND k.credential_id = ?
       WHERE p.id = ? AND ${guard}`,
      session.id,
      session.user_agent_hint,
      session.created_at,
      session.created_at,
      nowIso(session.expires_at),
      session.credential_id,
      session.principal_id,
      ...guardValues,
    );
  }

  async listPasskeys(principalId: string): Promise<OwnerPasskeyRecord[]> {
    const result = await this.#sql(
      `SELECT ${PASSKEY_COLUMNS} FROM owner_passkeys WHERE principal_id = ?
       ORDER BY created_at, credential_id LIMIT ${MAX_OWNER_PASSKEYS}`,
      principalId,
    ).all<PasskeyRow>();
    return (result.results || []).map(passkeyFromRow);
  }

  async getPasskey(credentialId: string): Promise<OwnerPasskeyRecord | null> {
    const row = await this.#sql(
      `SELECT ${PASSKEY_COLUMNS} FROM owner_passkeys WHERE credential_id = ?`,
      credentialId,
    ).first<PasskeyRow>();
    return row ? passkeyFromRow(row) : null;
  }

  async putInitialPasskey(passkey: OwnerPasskeyRecord): Promise<boolean> {
    const [inserted] = await this.#batch([
      this.#insertPasskey(
        passkey,
        "NOT EXISTS (SELECT 1 FROM owner_passkeys WHERE principal_id = ?)",
        passkey.principal_id,
      ),
      this.#sql(
        `UPDATE principals SET webauthn_user_id = ?
         WHERE id = ? AND EXISTS (SELECT 1 FROM owner_passkeys WHERE credential_id = ? AND principal_id = ?)`,
        passkey.webauthn_user_id,
        passkey.principal_id,
        passkey.credential_id,
        passkey.principal_id,
      ),
    ]);
    return changes(inserted) === 1;
  }

  async addPasskey(passkey: OwnerPasskeyRecord): Promise<boolean> {
    const result = await this.#insertPasskey(
      passkey,
      `(SELECT COUNT(*) FROM owner_passkeys WHERE principal_id = ?) < ${MAX_OWNER_PASSKEYS}
       AND (SELECT webauthn_user_id FROM principals WHERE id = ?) = ?
       AND NOT EXISTS (SELECT 1 FROM owner_passkeys WHERE credential_id = ?)`,
      passkey.principal_id,
      passkey.principal_id,
      passkey.webauthn_user_id,
      passkey.credential_id,
    ).run();
    return changes(result) === 1;
  }

  async updatePasskeyUsage(
    credentialId: string,
    expectedCounter: number,
    nextCounter: number,
    deviceType: OwnerPasskeyRecord["device_type"],
    backedUp: boolean,
  ): Promise<boolean> {
    const updated = await this.#sql(
      `UPDATE owner_passkeys SET counter = ?, device_type = ?, backed_up = ?, last_used_at = ?
       WHERE credential_id = ? AND counter = ? RETURNING credential_id`,
      nextCounter,
      deviceType,
      backedUp ? 1 : 0,
      nowIso(),
      credentialId,
      expectedCounter,
    ).first<{ credential_id: string }>();
    return updated?.credential_id === credentialId;
  }

  async renamePasskey(principalId: string, credentialId: string, label: string): Promise<boolean> {
    const result = await this.#sql(
      `UPDATE owner_passkeys SET label = ? WHERE credential_id = ? AND principal_id = ?`,
      label,
      credentialId,
      principalId,
    ).run();
    return changes(result) === 1;
  }

  async deletePasskey(principalId: string, credentialId: string, rpId: string): Promise<boolean> {
    // One statement, so two concurrent deletes cannot both see a second passkey.
    const deleted = await this.#sql(
      `DELETE FROM owner_passkeys
       WHERE credential_id = ? AND principal_id = ?
         AND (rp_id != ? OR (SELECT COUNT(*) FROM owner_passkeys WHERE principal_id = ? AND rp_id = ?) > 1)
       RETURNING credential_id`,
      credentialId,
      principalId,
      rpId,
      principalId,
      rpId,
    ).first<{ credential_id: string }>();
    if (deleted?.credential_id !== credentialId) return false;
    await this.#sql(`DELETE FROM owner_sessions WHERE credential_id = ?`, credentialId).run();
    return true;
  }

  async webauthnUserId(principalId: string): Promise<string | null> {
    const row = await this.#sql(`SELECT webauthn_user_id FROM principals WHERE id = ?`, principalId)
      .first<{ webauthn_user_id: string | null }>();
    return row?.webauthn_user_id ?? null;
  }

  async putChallenge(challenge: OwnerAuthChallenge): Promise<boolean> {
    const now = nowIso();
    const sweep = this.#sql(`DELETE FROM owner_auth_challenges WHERE expires_at <= ?`, now);
    const insert = this.#sql(
      `INSERT INTO owner_auth_challenges
       (id, kind, challenge, webauthn_user_id, return_to, principal_id, session_id, label,
        recovery_code_id, expires_at, created_at)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM owner_auth_challenges WHERE kind = ?) < ${MAX_OWNER_CHALLENGES}
         AND NOT EXISTS (SELECT 1 FROM owner_auth_challenges WHERE id = ?)`,
      challenge.id,
      challenge.kind,
      challenge.challenge,
      challenge.webauthn_user_id ?? null,
      challenge.return_to,
      challenge.principal_id ?? null,
      challenge.session_id ?? null,
      challenge.label ?? null,
      challenge.recovery_code_id ?? null,
      nowIso(challenge.expires_at),
      challenge.created_at,
      challenge.kind,
      challenge.id,
    );
    const statements = [sweep];
    if (challenge.kind === "authenticate") {
      statements.push(this.#sql(
        `DELETE FROM owner_auth_challenges
         WHERE id IN (
           SELECT id FROM owner_auth_challenges WHERE kind = 'authenticate'
           ORDER BY rowid DESC LIMIT -1 OFFSET ${MAX_OWNER_CHALLENGES - 1}
         ) AND NOT EXISTS (SELECT 1 FROM owner_auth_challenges WHERE id = ?)`,
        challenge.id,
      ));
    }
    const results = await this.#batch([...statements, insert]);
    return changes(results.at(-1)) === 1;
  }

  async takeChallenge(id: string, kind: OwnerChallengeKind): Promise<OwnerAuthChallenge | null> {
    const row = await this.#sql(
      `DELETE FROM owner_auth_challenges WHERE id = ? AND kind = ? AND expires_at > ?
       RETURNING challenge, webauthn_user_id, return_to, principal_id, session_id, label,
                 recovery_code_id, expires_at, created_at`,
      id,
      kind,
      nowIso(),
    ).first<Record<string, string | null>>();
    if (!row) return null;
    const optional = (key: string) => row[key] ?? undefined;
    return {
      id,
      kind,
      challenge: row.challenge!,
      webauthn_user_id: optional("webauthn_user_id"),
      return_to: row.return_to!,
      principal_id: optional("principal_id"),
      session_id: optional("session_id"),
      label: optional("label"),
      recovery_code_id: optional("recovery_code_id"),
      expires_at: Date.parse(row.expires_at!),
      created_at: row.created_at!,
    };
  }

  async createSession(session: NewOwnerSession): Promise<OwnerSessionRecord | null> {
    await this.#sql(
      `DELETE FROM owner_sessions WHERE id IN (
         SELECT id FROM owner_sessions WHERE principal_id = ?
         ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ${MAX_OWNER_SESSIONS - 1})`,
      session.principal_id,
    ).run();
    await this.#insertSession(session).run();
    return this.getSession(session.id, Date.now());
  }

  async getSession(id: string, nowMs: number): Promise<OwnerSessionRecord | null> {
    const row = await this.#sql(
      `SELECT ${SESSION_COLUMNS} ${LIVE_SESSION_JOIN} AND s.id = ?`,
      nowIso(nowMs),
      id,
    ).first<SessionRow>();
    return row ? sessionFromRow(row) : null;
  }

  async listSessions(principalId: string, nowMs: number): Promise<OwnerSessionRecord[]> {
    const result = await this.#sql(
      `SELECT ${SESSION_COLUMNS} ${LIVE_SESSION_JOIN} AND s.principal_id = ?
       ORDER BY s.created_at DESC LIMIT ${MAX_OWNER_SESSIONS}`,
      nowIso(nowMs),
      principalId,
    ).all<SessionRow>();
    return (result.results || []).map(sessionFromRow);
  }

  async revokeSession(id: string): Promise<void> {
    await this.#sql(`UPDATE owner_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, nowIso(), id).run();
  }

  async revokeAllSessions(principalId: string): Promise<void> {
    // The epoch advance alone invalidates every session; the delete is cleanup.
    await this.#sql(`UPDATE principals SET session_epoch = session_epoch + 1 WHERE id = ?`, principalId).run();
    await this.#sql(`DELETE FROM owner_sessions WHERE principal_id = ?`, principalId).run();
  }

  async replaceRecoveryCodes(
    principalId: string,
    batchId: string,
    codes: Array<{ id: string; code_hash: string }>,
    createdAt: string,
  ): Promise<void> {
    await this.#batch([
      this.#sql(
        `UPDATE owner_recovery_codes SET revoked_at = ?
         WHERE principal_id = ? AND used_at IS NULL AND revoked_at IS NULL`,
        createdAt,
        principalId,
      ),
      ...codes.map((code) =>
        this.#sql(
          `INSERT INTO owner_recovery_codes (id, principal_id, batch_id, code_hash, created_at)
           VALUES (?, ?, ?, ?, ?)`,
          code.id,
          principalId,
          batchId,
          code.code_hash,
          createdAt,
        )
      ),
    ]);
  }

  async findRecoveryCode(codeHash: string): Promise<{ id: string; principal_id: string } | null> {
    return this.#sql(
      `SELECT id, principal_id FROM owner_recovery_codes
       WHERE code_hash = ? AND used_at IS NULL AND revoked_at IS NULL`,
      codeHash,
    ).first<{ id: string; principal_id: string }>();
  }

  async countRecoveryCodes(principalId: string): Promise<number> {
    const row = await this.#sql(
      `SELECT COUNT(*) AS n FROM owner_recovery_codes
       WHERE principal_id = ? AND used_at IS NULL AND revoked_at IS NULL`,
      principalId,
    ).first<{ n: number }>();
    return Number(row?.n ?? 0);
  }

  async redeemRecoveryCode(redemption: RecoveryRedemption): Promise<OwnerSessionRecord | null> {
    const { codeId, ceremonyId, passkey, session } = redemption;
    const principalId = passkey.principal_id;
    if (session.principal_id !== principalId || session.credential_id !== passkey.credential_id) return null;
    // Statement 1 is the only claim; every later statement requires exactly
    // this ceremony's consumption, so a lost race changes nothing.
    await this.#batch([
      this.#sql(
        `UPDATE owner_recovery_codes SET used_at = ?, consumed_by = ?
         WHERE id = ? AND principal_id = ? AND used_at IS NULL AND revoked_at IS NULL
           AND (SELECT webauthn_user_id FROM principals WHERE id = ?) = ?
           AND NOT EXISTS (SELECT 1 FROM owner_passkeys WHERE credential_id = ?)
           AND NOT EXISTS (SELECT 1 FROM owner_sessions WHERE id = ?)`,
        session.created_at,
        ceremonyId,
        codeId,
        principalId,
        principalId,
        passkey.webauthn_user_id,
        passkey.credential_id,
        session.id,
      ),
      this.#sql(
        `DELETE FROM owner_passkeys WHERE credential_id = (
           SELECT credential_id FROM owner_passkeys WHERE principal_id = ?
           ORDER BY COALESCE(last_used_at, created_at), created_at, credential_id LIMIT 1
         ) AND (SELECT COUNT(*) FROM owner_passkeys WHERE principal_id = ?) >= ${MAX_OWNER_PASSKEYS}
           AND ${RECOVERY_CONSUMED}`,
        principalId, principalId, codeId, ceremonyId,
      ),
      this.#insertPasskey(passkey, RECOVERY_CONSUMED, codeId, ceremonyId),
      this.#sql(
        `UPDATE principals SET session_epoch = session_epoch + 1 WHERE id = ? AND ${RECOVERY_CONSUMED}`,
        principalId,
        codeId,
        ceremonyId,
      ),
      this.#sql(`DELETE FROM owner_sessions WHERE principal_id = ? AND ${RECOVERY_CONSUMED}`, principalId, codeId, ceremonyId),
      this.#insertSession(session, RECOVERY_CONSUMED, codeId, ceremonyId),
    ]);
    return this.getSession(session.id, Date.now());
  }

  async putPushSubscription(subscription: OwnerPushSubscription): Promise<boolean> {
    const result = await this.#sql(
      `INSERT INTO owner_push_subscriptions (id, principal_id, endpoint, p256dh, auth, created_at)
       SELECT ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) FROM owner_push_subscriptions WHERE principal_id = ?) < ${MAX_OWNER_PUSH_SUBSCRIPTIONS}
          OR EXISTS (SELECT 1 FROM owner_push_subscriptions WHERE endpoint = ?)
       ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth, consecutive_failures = 0
       WHERE owner_push_subscriptions.principal_id = excluded.principal_id`,
      subscription.id,
      subscription.principal_id,
      subscription.endpoint,
      subscription.p256dh,
      subscription.auth,
      subscription.created_at,
      subscription.principal_id,
      subscription.endpoint,
    ).run();
    return changes(result) === 1;
  }

  async listPushSubscriptions(principalId: string): Promise<OwnerPushSubscription[]> {
    const result = await this.#sql(
      `SELECT id, principal_id, endpoint, p256dh, auth, created_at, last_success_at, consecutive_failures
       FROM owner_push_subscriptions WHERE principal_id = ? ORDER BY created_at LIMIT ${MAX_OWNER_PUSH_SUBSCRIPTIONS}`,
      principalId,
    ).all<PushRow>();
    return (result.results || []).map((row) => ({
      ...row,
      consecutive_failures: Number(row.consecutive_failures),
      last_success_at: row.last_success_at ?? undefined,
    }));
  }

  async deletePushSubscription(principalId: string, endpoint: string): Promise<boolean> {
    const result = await this.#sql(
      `DELETE FROM owner_push_subscriptions WHERE principal_id = ? AND endpoint = ?`,
      principalId,
      endpoint,
    ).run();
    return changes(result) === 1;
  }

  async recordPushDelivery(id: string, outcome: PushDeliveryOutcome, at: string): Promise<void> {
    if (outcome === "gone") {
      await this.#sql(`DELETE FROM owner_push_subscriptions WHERE id = ?`, id).run();
    } else if (outcome === "ok") {
      await this.#sql(
        `UPDATE owner_push_subscriptions SET consecutive_failures = 0, last_success_at = ? WHERE id = ?`,
        at,
        id,
      ).run();
    } else {
      await this.#sql(
        `UPDATE owner_push_subscriptions SET consecutive_failures = consecutive_failures + 1 WHERE id = ?`,
        id,
      ).run();
    }
  }

  async sweep(nowMs: number): Promise<void> {
    const now = nowIso(nowMs);
    await this.#sql(`DELETE FROM owner_auth_challenges WHERE expires_at <= ?`, now).run();
    await this.#batch([
      this.#sql(`DELETE FROM owner_sessions WHERE expires_at <= ?`, now),
      this.#sql(`DELETE FROM owner_sessions WHERE revoked_at IS NOT NULL
         OR session_epoch <> (SELECT session_epoch FROM principals WHERE id = owner_sessions.principal_id)`),
    ]);
    await this.#sql(
      `DELETE FROM owner_push_subscriptions WHERE consecutive_failures >= ${PUSH_FAILURE_LIMIT}`,
    ).run();
  }
}
