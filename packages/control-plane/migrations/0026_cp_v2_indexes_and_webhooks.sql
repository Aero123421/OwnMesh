-- Control Plane v2: hot-path indexes (#338/#359), outbound approval webhook
-- targets (#389), and durable MCP v2 session taint (#368 INV-3).
-- Append-only and idempotent: every statement uses IF NOT EXISTS, so a
-- partially applied run converges when re-applied.
PRAGMA foreign_keys = ON;

-- Refresh-family revocation (`UPDATE oauth_tokens ... WHERE refresh_family = ?`)
-- previously scanned the whole token table.
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_refresh_family
  ON oauth_tokens(refresh_family);
-- Device listing by owner only ever reads non-revoked rows.
CREATE INDEX IF NOT EXISTS idx_devices_principal_active
  ON devices(principal_id) WHERE revoked = 0;
CREATE INDEX IF NOT EXISTS idx_grants_principal
  ON grants(principal_id);

-- Outbound approval webhook targets. URL and secrets are AES-GCM ciphertexts
-- (key derived from SESSION_SECRET); plaintext never lands in D1.
-- secret_prev_encrypted keeps the previous signing secret during rotation.
CREATE TABLE IF NOT EXISTS notification_targets (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 128),
  principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  adapter TEXT NOT NULL CHECK (adapter IN ('generic', 'ntfy', 'slack', 'discord', 'pushover')),
  url_encrypted TEXT NOT NULL CHECK (length(url_encrypted) BETWEEN 16 AND 8192),
  secret_encrypted TEXT CHECK (secret_encrypted IS NULL OR length(secret_encrypted) <= 4096),
  secret_prev_encrypted TEXT CHECK (secret_prev_encrypted IS NULL OR length(secret_prev_encrypted) <= 4096),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notification_targets_principal
  ON notification_targets(principal_id, enabled);

-- MCP v2 per-session taint. Once a session has read untrusted device output,
-- exfiltration-class tools fail closed for that session. Keyed by a hash of
-- (principal, MCP session id) so the raw session id is never stored.
CREATE TABLE IF NOT EXISTS mcp_session_taint (
  session_key TEXT PRIMARY KEY CHECK (length(session_key) = 64),
  principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  reason TEXT NOT NULL CHECK (length(reason) BETWEEN 1 AND 64),
  tainted_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_session_taint_expires
  ON mcp_session_taint(expires_at);
