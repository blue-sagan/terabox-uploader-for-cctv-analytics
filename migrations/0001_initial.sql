CREATE TABLE IF NOT EXISTS owner_tokens (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  envelope TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS token_locks (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  owner TEXT NOT NULL,
  lease_until INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS archive_idempotency (
  idempotency_key TEXT PRIMARY KEY,
  sha256 TEXT NOT NULL,
  object_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'completed')),
  archive_ref TEXT,
  lease_until INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS archive_idempotency_expiry_idx
  ON archive_idempotency (expires_at);

CREATE TABLE IF NOT EXISTS audit_events (
  event_id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  request_id TEXT,
  tenant_subject TEXT,
  object_name TEXT,
  sha256 TEXT,
  occurred_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_tenant_time_idx
  ON audit_events (tenant_subject, occurred_at);
