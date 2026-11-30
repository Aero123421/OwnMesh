-- Owner passkey lifecycle (#354, #327): several passkeys per owner, server-side
-- sessions that can be revoked, and one-time recovery codes.
--
-- Clean break: owner sessions are D1 rows and the cookie only names one.
-- `session_epoch` advances on revoke-all and recovery, so every older session and
-- presence proof fails at once. Passkeys carry the WebAuthn RP ID they were
-- registered for; only passkeys for the current RP ID are offered at sign-in.
PRAGMA foreign_keys = ON;

ALTER TABLE principals ADD COLUMN session_epoch INTEGER NOT NULL DEFAULT 1
  CHECK (session_epoch >= 1);
-- One WebAuthn user handle shared by every passkey of a principal, so an
-- authenticator shows one OwnMesh account instead of one per registration.
ALTER TABLE principals ADD COLUMN webauthn_user_id TEXT
  CHECK (webauthn_user_id IS NULL OR length(webauthn_user_id) BETWEEN 16 AND 128);

ALTER TABLE owner_passkeys ADD COLUMN label TEXT NOT NULL DEFAULT ''
  CHECK (length(label) <= 64);
ALTER TABLE owner_passkeys ADD COLUMN rp_id TEXT NOT NULL DEFAULT ''
  CHECK (length(rp_id) <= 253);
CREATE INDEX IF NOT EXISTS idx_owner_passkeys_principal_rp
  ON owner_passkeys(principal_id, rp_id);

-- WebAuthn challenges live five minutes, so the table is rebuilt to widen the
-- `kind` CHECK instead of copying rows that would expire before use.
DROP TABLE IF EXISTS owner_auth_challenges;
CREATE TABLE owner_auth_challenges (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 128),
  kind TEXT NOT NULL CHECK (
    kind IN ('register', 'authenticate', 'add_passkey', 'step_up_manage', 'recover_register')
  ),
  challenge TEXT NOT NULL CHECK (length(challenge) BETWEEN 16 AND 512),
  webauthn_user_id TEXT,
  return_to TEXT NOT NULL CHECK (length(return_to) BETWEEN 1 AND 4096),
  principal_id TEXT,
  session_id TEXT,
  label TEXT CHECK (label IS NULL OR length(label) <= 64),
  recovery_code_id TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_owner_auth_challenges_expiry
  ON owner_auth_challenges(expires_at);

CREATE TABLE IF NOT EXISTS owner_sessions (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 16 AND 128),
  principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL REFERENCES owner_passkeys(credential_id) ON DELETE CASCADE,
  session_epoch INTEGER NOT NULL CHECK (session_epoch >= 1),
  user_agent_hint TEXT NOT NULL DEFAULT '' CHECK (length(user_agent_hint) <= 64),
  created_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_owner_sessions_principal
  ON owner_sessions(principal_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_owner_sessions_credential
  ON owner_sessions(credential_id);

-- Only an HMAC-SHA256 of each code is stored ("ownmesh.owner.recovery.v1:").
-- `consumed_by` names the recovery ceremony that used the code, so the rest of
-- that recovery batch can require exactly this consumption.
CREATE TABLE IF NOT EXISTS owner_recovery_codes (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 128),
  principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  batch_id TEXT NOT NULL CHECK (length(batch_id) BETWEEN 8 AND 128),
  code_hash TEXT NOT NULL UNIQUE CHECK (length(code_hash) = 64),
  created_at TEXT NOT NULL,
  used_at TEXT,
  revoked_at TEXT,
  consumed_by TEXT
);
CREATE INDEX IF NOT EXISTS idx_owner_recovery_codes_principal
  ON owner_recovery_codes(principal_id, batch_id);
