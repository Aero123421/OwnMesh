-- Web Push subscriptions for approval notifications (#388).
-- A row stores only what RFC 8291 encryption needs. Notifications are
-- pointer-only and never carry approval authority (see src/web-push.ts).
-- At most 16 rows per principal; 404/410 from the push service deletes the row.
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS owner_push_subscriptions (
  id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 8 AND 128),
  principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
  endpoint TEXT NOT NULL UNIQUE CHECK (length(endpoint) BETWEEN 16 AND 2048),
  p256dh TEXT NOT NULL CHECK (length(p256dh) BETWEEN 80 AND 100),
  auth TEXT NOT NULL CHECK (length(auth) BETWEEN 16 AND 32),
  created_at TEXT NOT NULL,
  last_success_at TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0)
);
CREATE INDEX IF NOT EXISTS idx_owner_push_subscriptions_principal
  ON owner_push_subscriptions(principal_id);
