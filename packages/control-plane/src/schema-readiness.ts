/**
 * Structural schema readiness (tables, required columns, indexes).
 *
 * #338/#359: the probe used to issue one SELECT per table plus one
 * `sqlite_master` lookup per index, serially (~51 D1 round trips). It now reads
 * `sqlite_master` once and checks every present table's columns in a single
 * D1 batch. When the adapter has no batch (or any projection fails), it falls
 * back to per-table probes run concurrently, so each check stays exact.
 * Compatible with D1 (no PRAGMA dependency).
 */
import type { SqlDatabase, SqlStatement } from "./store.ts";

/** Cheap structural readiness of required tables/columns/indexes (0002–0029). */
export type SchemaReadiness = {
  schema_ready: boolean;
  checks: {
    /** 0002 OAuth/device enrollment + migration ledger */
    oauth_auth_codes: boolean;
    device_codes: boolean;
    used_refresh_tokens: boolean;
    enrollment_challenges: boolean;
    schema_migrations: boolean;
    /** 0003 lifecycle state + 0015 display-only labels */
    devices_status: boolean;
    revoked_refresh_families: boolean;
    device_credentials: boolean;
    device_verification_transactions: boolean;
    /** 0004 authorize consent transactions */
    authorize_transactions: boolean;
    /** 0005 MCP ops + 0006 claimed_at + 0007 claim ownership + 0008 action binding */
    mcp_operations: boolean;
    /** 0019 constant-cost MCP operation admission and retention lease */
    mcp_operation_tenant_counters: boolean;
    /** 0020 bounded audit retention and constant-cost admission */
    audit_event_tenant_counters: boolean;
    mcp_approval_transactions: boolean;
    mcp_approval_outbox: boolean;
    /** 0012 server-owned principal OAuth credential generation */
    principals_credential_generation: boolean;
    /** 0018 revocation epoch separated from routine refresh issuance (#162) */
    principals_revocation_epoch: boolean;
    /** 0013 owner passkeys + 0024 multi-passkey lifecycle, sessions, recovery codes */
    owner_passkeys: boolean;
    owner_auth_challenges: boolean;
    principals_owner_session: boolean;
    owner_sessions: boolean;
    owner_recovery_codes: boolean;
    /** 0025 Web Push subscriptions for approval notifications */
    owner_push_subscriptions: boolean;
    /** 0014 independent rolling refresh-token inactivity deadline */
    oauth_tokens_refresh_lifetime: boolean;
    /** 0017 authorization-code redemption receipt binding */
    oauth_tokens_auth_code_redemption: boolean;
    /** 0016 device-scoped workspace custody (workspace ids are device-local) */
    device_workspaces: boolean;
    device_workspace_members: boolean;
    /** 0022 write probe + operation-store cutover (Issue #224 plan F) */
    quota_probe: boolean;
    operation_store_cutover: boolean;
    /** 0026 outbound approval webhook targets (#389) + MCP v2 session taint (#368) */
    notification_targets: boolean;
    mcp_session_taint: boolean;
    /** 0027 SRE/DR: containment tombstones, lockdown mirror, audit checkpoints, device token bindings */
    device_containment: boolean;
    lockdown_state: boolean;
    audit_chain_checkpoints: boolean;
    device_token_bindings: boolean;
    audit_ledger_checkpoints: boolean;
  };
};

/** Objects probed by schemaReadiness (table → required columns + indexes). */
export const SCHEMA_READINESS_OBJECTS: Record<
  keyof SchemaReadiness["checks"],
  { table: string; columns: string[]; indexes?: string[] }
> = {
  device_workspaces: {
    table: "device_workspaces",
    columns: [
      "workspace_id",
      "tenant_id",
      "device_id",
      "owner_principal_id",
      "version",
      "local_generation",
      "active",
      "created_at",
      "updated_at",
    ],
    indexes: ["idx_device_workspaces_tenant_device", "idx_device_workspaces_owner"],
  },
  device_workspace_members: {
    table: "device_workspace_members",
    columns: ["device_id", "workspace_id", "principal_id", "created_at"],
    indexes: ["idx_device_workspace_members_principal"],
  },
  oauth_tokens_refresh_lifetime: {
    table: "oauth_tokens",
    columns: ["refresh_expires_at", "resource"],
  },
  oauth_tokens_auth_code_redemption: {
    table: "oauth_tokens",
    columns: ["auth_code_hash", "resource"],
    indexes: ["idx_oauth_tokens_auth_code_hash"],
  },
  oauth_auth_codes: {
    table: "oauth_auth_codes",
    columns: [
      "code_hash",
      "client_id",
      "principal_id",
      "redirect_uri",
      "scope",
      "code_challenge",
      "code_challenge_method",
      "expires_at",
      "used",
      "created_at",
      "resource",
    ],
    indexes: ["idx_auth_codes_client"],
  },
  device_codes: {
    table: "device_codes",
    columns: [
      "device_code_hash",
      "user_code",
      "client_id",
      "scope",
      "verification_uri",
      "interval_sec",
      "expires_at",
      "status",
      "principal_id",
      "last_polled_at",
      "created_at",
      "resource",
    ],
    indexes: ["idx_device_codes_user"],
  },
  used_refresh_tokens: {
    table: "used_refresh_tokens",
    columns: ["refresh_token_hash", "refresh_family", "used_at"],
    indexes: ["idx_used_refresh_family"],
  },
  enrollment_challenges: {
    table: "enrollment_challenges",
    columns: [
      "id",
      "device_id",
      "nonce",
      "message",
      "expires_at",
      "consumed",
      "created_at",
    ],
    indexes: ["idx_enroll_device"],
  },
  schema_migrations: {
    table: "schema_migrations",
    columns: ["id", "applied_at"],
  },
  devices_status: { table: "devices", columns: ["status", "labels_json"] },
  revoked_refresh_families: {
    table: "revoked_refresh_families",
    columns: ["refresh_family", "detected_at"],
  },
  device_credentials: {
    table: "device_credentials",
    columns: [
      "credential_hash",
      "device_id",
      "tenant_id",
      "principal_id",
      "role",
      "expires_at",
      "revoked",
      "created_at",
    ],
    indexes: ["idx_device_credentials_device"],
  },
  device_verification_transactions: {
    table: "device_verification_transactions",
    columns: [
      "id",
      "csrf_hash",
      "user_code",
      "principal_id",
      "client_id",
      "scope",
      "expires_at",
      "consumed",
      "created_at",
    ],
    indexes: ["idx_device_verification_user"],
  },
  authorize_transactions: {
    table: "authorize_transactions",
    columns: [
      "id",
      "csrf_hash",
      "principal_id",
      "tenant_id",
      "client_id",
      "redirect_uri",
      "scope",
      "state",
      "code_challenge",
      "code_challenge_method",
      "expires_at",
      "consumed",
      "created_at",
      "resource",
    ],
    indexes: ["idx_authorize_tx_principal", "idx_authorize_tx_expires"],
  },
  mcp_operations: {
    table: "mcp_operations",
    columns: [
      "operation_id",
      "tenant_id",
      "principal_id",
      "device_id",
      "tool",
      "status",
      "summary",
      "data_json",
      "truncated",
      "next_cursor",
      "approval_required",
      "approval_url",
      "approval_id",
      "session_id",
      "warnings_json",
      "correlation_id",
      "payload_hash",
      "idempotency_key",
      "workspace_id",
      "expires_at",
      "claim_version",
      "action_json",
      "created_at",
      "updated_at",
    ],
    indexes: [
      "idx_mcp_ops_principal_tenant",
      "idx_mcp_ops_device",
      "idx_mcp_ops_correlation",
      // Issue #224 (0022): idx_mcp_ops_updated, idx_mcp_ops_idempotency, and
      // idx_mcp_ops_payload_hash were dropped as proven-redundant hot writes.
      "uq_mcp_ops_idempotency",
      "uq_mcp_ops_idempotency_no_device",
      "idx_mcp_ops_tombstone_expiry",
      "idx_mcp_ops_terminal_keyless_expiry",
      "idx_mcp_ops_terminal_keyed_expiry",
    ],
  },
  mcp_operation_tenant_counters: {
    table: "mcp_operation_tenant_counters",
    columns: ["tenant_id", "operation_count", "maintenance_after"],
  },
  audit_event_tenant_counters: {
    table: "audit_event_tenant_counters",
    columns: ["tenant_id", "event_count", "maintenance_after"],
  },
  mcp_approval_transactions: {
    table: "mcp_approval_transactions",
    columns: [
      "id",
      "csrf_hash",
      "operation_id",
      "principal_id",
      "tenant_id",
      "device_id",
      "expires_at",
      "consumed",
      "decision",
      "created_at",
    ],
    indexes: ["idx_mcp_apr_op", "idx_mcp_apr_principal", "idx_mcp_apr_expires"],
  },
  mcp_approval_outbox: {
    table: "mcp_approval_outbox",
    columns: [
      "id",
      "operation_id",
      "principal_id",
      "tenant_id",
      "device_id",
      "decision",
      "correlation_id",
      "delivery_status",
      "attempts",
      "last_error",
      "created_at",
      "delivered_at",
      "claimed_at",
      "claim_token",
      "claim_version",
    ],
    // Issue #224 (0022): idx_mcp_outbox_op dropped; operation_id UNIQUE covers it.
    indexes: ["idx_mcp_outbox_status"],
  },
  principals_credential_generation: {
    table: "principals",
    columns: ["id", "credential_generation"],
  },
  principals_revocation_epoch: {
    table: "principals",
    columns: ["id", "revocation_epoch", "revocation_reason"],
  },
  owner_passkeys: {
    table: "owner_passkeys",
    columns: [
      "credential_id",
      "principal_id",
      "webauthn_user_id",
      "public_key",
      "counter",
      "transports_json",
      "device_type",
      "backed_up",
      "created_at",
      "last_used_at",
      "label",
      "rp_id",
    ],
    indexes: ["idx_owner_passkeys_principal", "idx_owner_passkeys_principal_rp"],
  },
  owner_auth_challenges: {
    table: "owner_auth_challenges",
    columns: [
      "id", "kind", "challenge", "webauthn_user_id", "return_to", "principal_id",
      "session_id", "label", "recovery_code_id", "expires_at", "created_at",
    ],
    indexes: ["idx_owner_auth_challenges_expiry"],
  },
  principals_owner_session: {
    table: "principals",
    columns: ["id", "session_epoch", "webauthn_user_id"],
  },
  owner_sessions: {
    table: "owner_sessions",
    columns: [
      "id", "principal_id", "credential_id", "session_epoch", "user_agent_hint",
      "created_at", "last_seen_at", "expires_at", "revoked_at",
    ],
    indexes: ["idx_owner_sessions_principal", "idx_owner_sessions_credential"],
  },
  owner_recovery_codes: {
    table: "owner_recovery_codes",
    columns: ["id", "principal_id", "batch_id", "code_hash", "created_at", "used_at", "revoked_at", "consumed_by"],
    indexes: ["idx_owner_recovery_codes_principal"],
  },
  owner_push_subscriptions: {
    table: "owner_push_subscriptions",
    columns: [
      "id", "principal_id", "endpoint", "p256dh", "auth", "created_at",
      "last_success_at", "consecutive_failures",
    ],
    indexes: ["idx_owner_push_subscriptions_principal"],
  },
  /** 0022 write-probe row for quota-aware readiness (Issue #224 P4). */
  quota_probe: {
    table: "quota_probe",
    columns: ["id", "checked_at"],
  },
  /** 0022 per-tenant DeviceRoom operation-store cutover cursor (Issue #224 P2). */
  operation_store_cutover: {
    table: "operation_store_cutover",
    columns: ["tenant_id", "cutover_at"],
  },
  /** 0026 outbound approval webhook targets (#389) + refresh-family index (#338). */
  notification_targets: {
    table: "notification_targets",
    columns: [
      "id", "principal_id", "adapter", "url_encrypted", "secret_encrypted",
      "secret_prev_encrypted", "enabled", "created_at", "updated_at",
    ],
    indexes: ["idx_notification_targets_principal", "idx_oauth_tokens_refresh_family"],
  },
  mcp_session_taint: {
    table: "mcp_session_taint",
    columns: ["session_key", "principal_id", "reason", "tainted_at", "expires_at"],
    indexes: ["idx_mcp_session_taint_expires"],
  },
  /** 0027 stolen-device containment (#374) + lockdown mirror and audit checkpoints (#375). */
  device_containment: {
    table: "device_containment",
    columns: ["device_id", "tenant_id", "mode", "contained_at_ms", "tombstone_sig", "wipe_acked_at_ms", "reason"],
    indexes: ["idx_device_containment_tenant"],
  },
  lockdown_state: {
    table: "lockdown_state",
    columns: ["id", "epoch", "active", "reason", "triggered_by", "triggered_at_ms", "expires_at_ms"],
  },
  audit_ledger_checkpoints: {
    table: "audit_ledger_checkpoints",
    columns: ["scope", "seq", "prev_hash", "entry_hash", "manifest_sig", "entry_count", "created_at_ms", "r2_key"],
  },
  audit_chain_checkpoints: {
    table: "audit_chain_checkpoints",
    columns: ["seq", "prev_hash", "entry_hash", "manifest_sig", "entry_count", "created_at_ms", "r2_key"],
  },
  device_token_bindings: {
    table: "device_token_bindings",
    columns: ["device_id", "refresh_family", "created_at"],
  },
};

type ReadinessKey = keyof SchemaReadiness["checks"];
type ReadinessSpec = { table: string; columns: string[]; indexes?: string[] };

/** Every check reported as one fixed value (memory store / total failure). */
export function uniformReadinessChecks(value: boolean): SchemaReadiness["checks"] {
  return Object.fromEntries(
    Object.keys(SCHEMA_READINESS_OBJECTS).map((k) => [k, value]),
  ) as SchemaReadiness["checks"];
}

function projection(db: SqlDatabase, spec: ReadinessSpec): SqlStatement {
  // Throws when the table is missing or any listed column is absent.
  return db.prepare(`SELECT ${spec.columns.join(", ")} FROM ${spec.table} LIMIT 1`);
}

async function probeOne(db: SqlDatabase, spec: ReadinessSpec): Promise<boolean> {
  try {
    await projection(db, spec).first();
    return true;
  } catch {
    return false;
  }
}

/** Column checks for present tables: one batch, or exact per-table fallback. */
async function probeColumns(db: SqlDatabase, specs: ReadinessSpec[]): Promise<boolean[]> {
  if (specs.length === 0) return [];
  if (db.batch) {
    try {
      await db.batch(specs.map((spec) => projection(db, spec)));
      return specs.map(() => true);
    } catch {
      /* at least one projection failed: find which ones below */
    }
  }
  return Promise.all(specs.map((spec) => probeOne(db, spec)));
}

export async function probeSchemaReadiness(db: SqlDatabase): Promise<SchemaReadiness> {
  let names: Array<{ type: string; name: string }>;
  try {
    names = (await db
      .prepare("SELECT type, name FROM sqlite_master WHERE type IN ('table', 'index')")
      .all<{ type: string; name: string }>()).results;
  } catch {
    return { schema_ready: false, checks: uniformReadinessChecks(false) };
  }
  const tables = new Set(names.filter((row) => row.type === "table").map((row) => row.name));
  const indexes = new Set(names.filter((row) => row.type === "index").map((row) => row.name));
  const entries = Object.entries(SCHEMA_READINESS_OBJECTS) as Array<[ReadinessKey, ReadinessSpec]>;
  const candidates = entries.filter(([, spec]) =>
    tables.has(spec.table) && (spec.indexes ?? []).every((idx) => indexes.has(idx)));
  const columnsOk = await probeColumns(db, candidates.map(([, spec]) => spec));
  const checks = uniformReadinessChecks(false);
  candidates.forEach(([key], i) => {
    checks[key] = columnsOk[i] === true;
  });
  return { schema_ready: Object.values(checks).every(Boolean), checks };
}
