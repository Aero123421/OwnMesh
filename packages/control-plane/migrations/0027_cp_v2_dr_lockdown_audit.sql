-- Control Plane v2 SRE/DR (#374, #375): stolen-device containment tombstones,
-- the D1 mirror of the global lockdown state, audit-chain export checkpoints,
-- and the refresh families bound to a device at enrollment.
-- Append-only and idempotent: every statement uses IF NOT EXISTS / OR IGNORE,
-- so a partially applied run converges when re-applied.
PRAGMA foreign_keys = ON;

-- One row per contained device. The row is written in the same D1 batch that
-- revokes the device, its credentials, its device-bound grants, and its
-- device-bound OAuth refresh families. tombstone_sig is an HMAC over the
-- canonical tombstone; reconnect attempts receive it with 410 Gone.
CREATE TABLE IF NOT EXISTS device_containment (
  device_id TEXT PRIMARY KEY CHECK (length(device_id) BETWEEN 1 AND 128),
  tenant_id TEXT NOT NULL REFERENCES tenants(id),
  mode TEXT NOT NULL CHECK (mode IN ('revoke', 'wipe')),
  contained_at_ms INTEGER NOT NULL CHECK (contained_at_ms > 0),
  tombstone_sig TEXT NOT NULL CHECK (length(tombstone_sig) BETWEEN 16 AND 256),
  wipe_acked_at_ms INTEGER CHECK (wipe_acked_at_ms IS NULL OR wipe_acked_at_ms > 0),
  reason TEXT CHECK (reason IS NULL OR length(reason) <= 256)
);
CREATE INDEX IF NOT EXISTS idx_device_containment_tenant
  ON device_containment(tenant_id, contained_at_ms);

-- Singleton D1 mirror of LockdownCoordinatorDO. The Durable Object is the
-- authority (it keeps working while D1 is down); this row is written best
-- effort so operators can query the last known lockdown state from D1.
CREATE TABLE IF NOT EXISTS lockdown_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
  active INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0, 1)),
  reason TEXT CHECK (reason IS NULL OR length(reason) <= 256),
  triggered_by TEXT CHECK (triggered_by IS NULL OR length(triggered_by) <= 64),
  triggered_at_ms INTEGER,
  expires_at_ms INTEGER
);
INSERT OR IGNORE INTO lockdown_state (id, epoch, active) VALUES (1, 0, 0);

-- One row per sealed AuditLedgerDO export: the chain anchor, head, manifest
-- HMAC, and (when an archive bucket is bound) the archived object key.
CREATE TABLE IF NOT EXISTS audit_chain_checkpoints (
  seq INTEGER PRIMARY KEY,
  prev_hash TEXT NOT NULL CHECK (length(prev_hash) = 64),
  entry_hash TEXT NOT NULL CHECK (length(entry_hash) = 64),
  manifest_sig TEXT NOT NULL CHECK (length(manifest_sig) = 64),
  entry_count INTEGER NOT NULL CHECK (entry_count >= 0),
  created_at_ms INTEGER NOT NULL,
  r2_key TEXT CHECK (r2_key IS NULL OR length(r2_key) <= 512)
);

-- Refresh families whose bearer enrolled a device. That CLI credential lives
-- on the enrolled machine, so containing the device revokes these families.
CREATE TABLE IF NOT EXISTS device_token_bindings (
  device_id TEXT NOT NULL REFERENCES devices(id),
  refresh_family TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (device_id, refresh_family)
);
