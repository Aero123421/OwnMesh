/**
 * Persistence for built-in owner authentication: passkeys, WebAuthn
 * challenges, server-side sessions, recovery codes, and Web Push
 * subscriptions. `ControlPlaneStore.owner` exposes one implementation:
 * `MemoryOwnerStore` here for tests, `SqlOwnerStore` for D1.
 */

export const MAX_OWNER_PASSKEYS = 16;
export const MAX_OWNER_SESSIONS = 32;
export const MAX_OWNER_PUSH_SUBSCRIPTIONS = 16;
export const MAX_OWNER_CHALLENGES = 64;
/** Consecutive failed deliveries after which the sweep drops a push subscription. */
export const PUSH_FAILURE_LIMIT = 5;

export type OwnerPasskeyRecord = {
  credential_id: string;
  principal_id: string;
  webauthn_user_id: string;
  /** WebAuthn RP ID the credential is scoped to. */
  rp_id: string;
  label: string;
  public_key: Uint8Array;
  counter: number;
  transports: string[];
  device_type: "singleDevice" | "multiDevice";
  backed_up: boolean;
  created_at: string;
  last_used_at?: string;
};

export type OwnerChallengeKind =
  | "register"
  | "authenticate"
  | "add_passkey"
  | "step_up_manage"
  | "recover_register";

export type OwnerAuthChallenge = {
  id: string;
  kind: OwnerChallengeKind;
  challenge: string;
  webauthn_user_id?: string;
  return_to: string;
  /** Bound principal for ceremonies that run inside an owner session or recovery. */
  principal_id?: string;
  session_id?: string;
  label?: string;
  recovery_code_id?: string;
  expires_at: number;
  created_at: string;
};

export type OwnerSessionRecord = {
  id: string;
  principal_id: string;
  /** Passkey whose assertion opened the session; deleting it ends the session. */
  credential_id: string;
  session_epoch: number;
  user_agent_hint: string;
  created_at: string;
  last_seen_at: string;
  expires_at: number;
};

export type NewOwnerSession = Omit<OwnerSessionRecord, "session_epoch" | "last_seen_at">;

export type OwnerPushSubscription = {
  id: string;
  principal_id: string;
  endpoint: string;
  /** Base64url P-256 public key and auth secret from `PushSubscription.toJSON()`. */
  p256dh: string;
  auth: string;
  created_at: string;
  last_success_at?: string;
  consecutive_failures: number;
};

export type RecoveryRedemption = {
  codeId: string;
  /** Recovery ceremony id; the code is consumed by exactly this ceremony. */
  ceremonyId: string;
  passkey: OwnerPasskeyRecord;
  session: NewOwnerSession;
};

export type PushDeliveryOutcome = "ok" | "failed" | "gone";

export interface OwnerAuthStore {
  listPasskeys(principalId: string): Promise<OwnerPasskeyRecord[]>;
  getPasskey(credentialId: string): Promise<OwnerPasskeyRecord | null>;
  /** First passkey only: succeeds while the principal has none for any RP ID. */
  putInitialPasskey(passkey: OwnerPasskeyRecord): Promise<boolean>;
  /** Another passkey for an owner who has one; false at MAX_OWNER_PASSKEYS or on a duplicate id. */
  addPasskey(passkey: OwnerPasskeyRecord): Promise<boolean>;
  updatePasskeyUsage(
    credentialId: string,
    expectedCounter: number,
    nextCounter: number,
    deviceType: OwnerPasskeyRecord["device_type"],
    backedUp: boolean,
  ): Promise<boolean>;
  renamePasskey(principalId: string, credentialId: string, label: string): Promise<boolean>;
  /** Refuses to remove the principal's last passkey for `rpId`; ends that passkey's sessions. */
  deletePasskey(principalId: string, credentialId: string, rpId: string): Promise<boolean>;
  /** The user handle every passkey of this principal shares, once the first is registered. */
  webauthnUserId(principalId: string): Promise<string | null>;

  putChallenge(challenge: OwnerAuthChallenge): Promise<boolean>;
  takeChallenge(id: string, kind: OwnerChallengeKind): Promise<OwnerAuthChallenge | null>;

  /** Open a session at the principal's current epoch; null when the passkey is not registered. */
  createSession(session: NewOwnerSession): Promise<OwnerSessionRecord | null>;
  /** A live session: not revoked or expired, at the current epoch, its passkey still registered. */
  getSession(id: string, nowMs: number): Promise<OwnerSessionRecord | null>;
  listSessions(principalId: string, nowMs: number): Promise<OwnerSessionRecord[]>;
  revokeSession(id: string): Promise<void>;
  /** Advance the session epoch and delete every session of the principal. */
  revokeAllSessions(principalId: string): Promise<void>;

  /** Revoke every unused recovery code of the principal and store a new batch. */
  replaceRecoveryCodes(
    principalId: string,
    batchId: string,
    codes: Array<{ id: string; code_hash: string }>,
    createdAt: string,
  ): Promise<void>;
  /** An unused, unrevoked recovery code by its HMAC. */
  findRecoveryCode(codeHash: string): Promise<{ id: string; principal_id: string } | null>;
  countRecoveryCodes(principalId: string): Promise<number>;
  /**
   * One atomic step: consume the code, register the passkey, advance the
   * session epoch, delete every session, and open the new session.
   * Null when the code was already used or the passkey cap is reached.
   */
  redeemRecoveryCode(redemption: RecoveryRedemption): Promise<OwnerSessionRecord | null>;

  /** Insert or refresh a subscription; false at MAX_OWNER_PUSH_SUBSCRIPTIONS or a foreign endpoint. */
  putPushSubscription(subscription: OwnerPushSubscription): Promise<boolean>;
  listPushSubscriptions(principalId: string): Promise<OwnerPushSubscription[]>;
  deletePushSubscription(principalId: string, endpoint: string): Promise<boolean>;
  /** `gone` (404/410) deletes the subscription; `failed` counts toward PUSH_FAILURE_LIMIT. */
  recordPushDelivery(id: string, outcome: PushDeliveryOutcome, at: string): Promise<void>;

  /** Drop expired challenges and sessions, revoked rows, and failing push subscriptions. */
  sweep(nowMs: number): Promise<void>;
}

function clonePasskey(passkey: OwnerPasskeyRecord): OwnerPasskeyRecord {
  return { ...passkey, public_key: passkey.public_key.slice(), transports: [...passkey.transports] };
}

type MemoryRecoveryCode = {
  id: string;
  principal_id: string;
  batch_id: string;
  code_hash: string;
  used: boolean;
  revoked: boolean;
};

/** In-memory owner store with the same guards the SQL statements enforce. */
export class MemoryOwnerStore implements OwnerAuthStore {
  readonly passkeys = new Map<string, OwnerPasskeyRecord>();
  readonly challenges = new Map<string, OwnerAuthChallenge>();
  readonly sessions = new Map<string, OwnerSessionRecord & { revoked: boolean }>();
  readonly recoveryCodes = new Map<string, MemoryRecoveryCode>();
  readonly pushSubscriptions = new Map<string, OwnerPushSubscription>();
  readonly principals = new Map<string, { session_epoch: number; webauthn_user_id?: string }>();

  #principal(principalId: string) {
    let state = this.principals.get(principalId);
    if (!state) {
      state = { session_epoch: 1 };
      this.principals.set(principalId, state);
    }
    return state;
  }

  #passkeysOf(principalId: string): OwnerPasskeyRecord[] {
    return [...this.passkeys.values()].filter((passkey) => passkey.principal_id === principalId);
  }

  #store(passkey: OwnerPasskeyRecord): void {
    this.passkeys.set(passkey.credential_id, clonePasskey(passkey));
    this.#principal(passkey.principal_id).webauthn_user_id ??= passkey.webauthn_user_id;
  }

  #canAdd(passkey: OwnerPasskeyRecord): boolean {
    const state = this.principals.get(passkey.principal_id);
    return (
      !this.passkeys.has(passkey.credential_id) &&
      this.#passkeysOf(passkey.principal_id).length < MAX_OWNER_PASSKEYS &&
      state?.webauthn_user_id === passkey.webauthn_user_id
    );
  }

  #openSession(session: NewOwnerSession): OwnerSessionRecord | null {
    const passkey = this.passkeys.get(session.credential_id);
    if (!passkey || passkey.principal_id !== session.principal_id || this.sessions.has(session.id)) return null;
    const live = [...this.sessions.values()]
      .filter((item) => item.principal_id === session.principal_id)
      .sort((a, b) => a.created_at.localeCompare(b.created_at));
    while (live.length >= MAX_OWNER_SESSIONS) this.sessions.delete(live.shift()!.id);
    const record = {
      ...session,
      session_epoch: this.#principal(session.principal_id).session_epoch,
      last_seen_at: session.created_at,
    };
    this.sessions.set(record.id, { ...record, revoked: false });
    return record;
  }

  #dropSessions(match: (session: OwnerSessionRecord) => boolean): void {
    for (const [id, session] of this.sessions) if (match(session)) this.sessions.delete(id);
  }

  async listPasskeys(principalId: string): Promise<OwnerPasskeyRecord[]> {
    return this.#passkeysOf(principalId)
      .sort((a, b) => a.created_at.localeCompare(b.created_at) || a.credential_id.localeCompare(b.credential_id))
      .map(clonePasskey);
  }

  async getPasskey(credentialId: string): Promise<OwnerPasskeyRecord | null> {
    const passkey = this.passkeys.get(credentialId);
    return passkey ? clonePasskey(passkey) : null;
  }

  async putInitialPasskey(passkey: OwnerPasskeyRecord): Promise<boolean> {
    if (this.#passkeysOf(passkey.principal_id).length > 0 || this.passkeys.has(passkey.credential_id)) return false;
    this.#principal(passkey.principal_id).webauthn_user_id = passkey.webauthn_user_id;
    this.#store(passkey);
    return true;
  }

  async addPasskey(passkey: OwnerPasskeyRecord): Promise<boolean> {
    if (!this.#canAdd(passkey)) return false;
    this.#store(passkey);
    return true;
  }

  async updatePasskeyUsage(
    credentialId: string,
    expectedCounter: number,
    nextCounter: number,
    deviceType: OwnerPasskeyRecord["device_type"],
    backedUp: boolean,
  ): Promise<boolean> {
    const passkey = this.passkeys.get(credentialId);
    if (!passkey || passkey.counter !== expectedCounter) return false;
    Object.assign(passkey, {
      counter: nextCounter,
      device_type: deviceType,
      backed_up: backedUp,
      last_used_at: new Date().toISOString(),
    });
    return true;
  }

  async renamePasskey(principalId: string, credentialId: string, label: string): Promise<boolean> {
    const passkey = this.passkeys.get(credentialId);
    if (!passkey || passkey.principal_id !== principalId) return false;
    passkey.label = label;
    return true;
  }

  async deletePasskey(principalId: string, credentialId: string, rpId: string): Promise<boolean> {
    const passkey = this.passkeys.get(credentialId);
    if (!passkey || passkey.principal_id !== principalId) return false;
    const sameRp = this.#passkeysOf(principalId).filter((item) => item.rp_id === rpId).length;
    if (passkey.rp_id === rpId && sameRp <= 1) return false;
    this.passkeys.delete(credentialId);
    this.#dropSessions((session) => session.credential_id === credentialId);
    return true;
  }

  async webauthnUserId(principalId: string): Promise<string | null> {
    return this.principals.get(principalId)?.webauthn_user_id ?? null;
  }

  async putChallenge(challenge: OwnerAuthChallenge): Promise<boolean> {
    const now = Date.now();
    for (const [id, item] of this.challenges) if (item.expires_at <= now) this.challenges.delete(id);
    if (this.challenges.has(challenge.id)) return false;
    const sameKind = [...this.challenges.values()].filter((item) => item.kind === challenge.kind);
    if (sameKind.length >= MAX_OWNER_CHALLENGES) {
      if (challenge.kind !== "authenticate") return false;
      for (const oldest of sameKind.slice(0, sameKind.length - MAX_OWNER_CHALLENGES + 1)) {
        this.challenges.delete(oldest.id);
      }
    }
    this.challenges.set(challenge.id, { ...challenge });
    return true;
  }

  async takeChallenge(id: string, kind: OwnerChallengeKind): Promise<OwnerAuthChallenge | null> {
    const challenge = this.challenges.get(id);
    if (!challenge || challenge.kind !== kind || challenge.expires_at <= Date.now()) return null;
    this.challenges.delete(id);
    return { ...challenge };
  }

  async createSession(session: NewOwnerSession): Promise<OwnerSessionRecord | null> {
    return this.#openSession(session);
  }

  async getSession(id: string, nowMs: number): Promise<OwnerSessionRecord | null> {
    const session = this.sessions.get(id);
    if (
      !session ||
      session.revoked ||
      session.expires_at <= nowMs ||
      session.session_epoch !== this.principals.get(session.principal_id)?.session_epoch ||
      this.passkeys.get(session.credential_id)?.principal_id !== session.principal_id
    ) {
      return null;
    }
    const { revoked: _revoked, ...record } = session;
    return record;
  }

  async listSessions(principalId: string, nowMs: number): Promise<OwnerSessionRecord[]> {
    const live: OwnerSessionRecord[] = [];
    for (const session of this.sessions.values()) {
      if (session.principal_id !== principalId) continue;
      const record = await this.getSession(session.id, nowMs);
      if (record) live.push(record);
    }
    return live.sort((a, b) => b.created_at.localeCompare(a.created_at));
  }

  async revokeSession(id: string): Promise<void> {
    const session = this.sessions.get(id);
    if (session) session.revoked = true;
  }

  async revokeAllSessions(principalId: string): Promise<void> {
    this.#principal(principalId).session_epoch += 1;
    this.#dropSessions((session) => session.principal_id === principalId);
  }

  async replaceRecoveryCodes(
    principalId: string,
    batchId: string,
    codes: Array<{ id: string; code_hash: string }>,
  ): Promise<void> {
    for (const code of this.recoveryCodes.values()) {
      if (code.principal_id === principalId && !code.used) code.revoked = true;
    }
    for (const code of codes) {
      this.recoveryCodes.set(code.id, {
        ...code,
        principal_id: principalId,
        batch_id: batchId,
        used: false,
        revoked: false,
      });
    }
  }

  async findRecoveryCode(codeHash: string): Promise<{ id: string; principal_id: string } | null> {
    for (const code of this.recoveryCodes.values()) {
      if (code.code_hash === codeHash && !code.used && !code.revoked) {
        return { id: code.id, principal_id: code.principal_id };
      }
    }
    return null;
  }

  async countRecoveryCodes(principalId: string): Promise<number> {
    let count = 0;
    for (const code of this.recoveryCodes.values()) {
      if (code.principal_id === principalId && !code.used && !code.revoked) count += 1;
    }
    return count;
  }

  async redeemRecoveryCode(redemption: RecoveryRedemption): Promise<OwnerSessionRecord | null> {
    const { passkey, session } = redemption;
    const code = this.recoveryCodes.get(redemption.codeId);
    if (
      !code ||
      code.used ||
      code.revoked ||
      code.principal_id !== passkey.principal_id ||
      session.principal_id !== passkey.principal_id ||
      session.credential_id !== passkey.credential_id ||
      this.passkeys.has(passkey.credential_id) ||
      this.sessions.has(session.id) ||
      this.principals.get(passkey.principal_id)?.webauthn_user_id !== passkey.webauthn_user_id
    ) {
      return null;
    }
    const owned = this.#passkeysOf(passkey.principal_id);
    if (owned.length >= MAX_OWNER_PASSKEYS) {
      const oldest = owned.sort((a, b) =>
        (a.last_used_at ?? a.created_at).localeCompare(b.last_used_at ?? b.created_at) ||
        a.created_at.localeCompare(b.created_at) || a.credential_id.localeCompare(b.credential_id)
      )[0];
      if (oldest) this.passkeys.delete(oldest.credential_id);
    }
    code.used = true;
    this.#store(passkey);
    await this.revokeAllSessions(passkey.principal_id);
    return this.#openSession(session);
  }

  async putPushSubscription(subscription: OwnerPushSubscription): Promise<boolean> {
    const existing = [...this.pushSubscriptions.values()].find((item) => item.endpoint === subscription.endpoint);
    if (existing) {
      if (existing.principal_id !== subscription.principal_id) return false;
      Object.assign(existing, { p256dh: subscription.p256dh, auth: subscription.auth, consecutive_failures: 0 });
      return true;
    }
    const owned = [...this.pushSubscriptions.values()].filter((item) => item.principal_id === subscription.principal_id);
    if (owned.length >= MAX_OWNER_PUSH_SUBSCRIPTIONS) return false;
    this.pushSubscriptions.set(subscription.id, { ...subscription });
    return true;
  }

  async listPushSubscriptions(principalId: string): Promise<OwnerPushSubscription[]> {
    return [...this.pushSubscriptions.values()]
      .filter((item) => item.principal_id === principalId)
      .map((item) => ({ ...item }));
  }

  async deletePushSubscription(principalId: string, endpoint: string): Promise<boolean> {
    for (const [id, item] of this.pushSubscriptions) {
      if (item.principal_id === principalId && item.endpoint === endpoint) {
        this.pushSubscriptions.delete(id);
        return true;
      }
    }
    return false;
  }

  async recordPushDelivery(id: string, outcome: PushDeliveryOutcome, at: string): Promise<void> {
    const subscription = this.pushSubscriptions.get(id);
    if (!subscription) return;
    if (outcome === "gone") this.pushSubscriptions.delete(id);
    else if (outcome === "ok") Object.assign(subscription, { consecutive_failures: 0, last_success_at: at });
    else subscription.consecutive_failures += 1;
  }

  async sweep(nowMs: number): Promise<void> {
    for (const [id, item] of this.challenges) if (item.expires_at <= nowMs) this.challenges.delete(id);
    for (const [id, item] of this.sessions) {
      if (item.revoked || item.expires_at <= nowMs || !(await this.getSession(id, nowMs))) this.sessions.delete(id);
    }
    for (const [id, item] of this.pushSubscriptions) {
      if (item.consecutive_failures >= PUSH_FAILURE_LIMIT) this.pushSubscriptions.delete(id);
    }
  }
}
