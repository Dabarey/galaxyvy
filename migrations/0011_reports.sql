-- Reports of posts and profiles, reviewed by admins
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  reporter_id TEXT NOT NULL,
  target_type TEXT NOT NULL,          -- 'item' or 'user'
  target_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,             -- the account being reported
  reason TEXT NOT NULL,
  details TEXT,
  status TEXT NOT NULL DEFAULT 'open', -- open, removed, suspended, dismissed
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  resolved_at TEXT,
  resolved_by TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS reports_once ON reports (reporter_id, target_type, target_id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS reports_status ON reports (status, created_at);
CREATE INDEX IF NOT EXISTS reports_target ON reports (target_type, target_id);
