-- Cover ordered operation history and the smaller pending approval inbox.
CREATE INDEX IF NOT EXISTS idx_mcp_ops_tenant_principal_created
  ON mcp_operations(tenant_id, principal_id, created_at DESC, operation_id DESC);
CREATE INDEX IF NOT EXISTS idx_mcp_ops_pending_approval_created
  ON mcp_operations(tenant_id, principal_id, created_at DESC, operation_id DESC)
  WHERE status = 'approval_required';

CREATE INDEX IF NOT EXISTS idx_oauth_tokens_created_at ON oauth_tokens(created_at);
CREATE INDEX IF NOT EXISTS idx_devices_unrevoked_status ON devices(status) WHERE revoked = 0;
CREATE INDEX IF NOT EXISTS idx_owner_sessions_expires_at ON owner_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_owner_push_subscriptions_failed
  ON owner_push_subscriptions(consecutive_failures) WHERE consecutive_failures >= 5;
CREATE INDEX IF NOT EXISTS idx_grants_tenant_resource ON grants(tenant_id, resource);
CREATE INDEX IF NOT EXISTS idx_owner_auth_challenges_kind ON owner_auth_challenges(kind);

-- Each tenant and the deployment have independent audit sequence numbers.
CREATE TABLE IF NOT EXISTS audit_ledger_checkpoints (
  scope TEXT NOT NULL,
  seq INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  entry_hash TEXT NOT NULL,
  manifest_sig TEXT NOT NULL,
  entry_count INTEGER NOT NULL,
  created_at_ms INTEGER NOT NULL,
  r2_key TEXT,
  PRIMARY KEY (scope, seq)
);
