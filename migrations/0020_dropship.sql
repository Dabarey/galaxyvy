-- Dropshipping through CJdropshipping (only for accounts listed in DROPSHIP_USERS)
ALTER TABLE items ADD COLUMN dropship_vid TEXT;
ALTER TABLE items ADD COLUMN dropship_pid TEXT;
ALTER TABLE items ADD COLUMN dropship_logistic TEXT;
ALTER TABLE items ADD COLUMN dropship_from TEXT;
ALTER TABLE items ADD COLUMN dropship_countries TEXT;
ALTER TABLE items ADD COLUMN dropship_days TEXT;
ALTER TABLE items ADD COLUMN dropship_cost_usd REAL;
ALTER TABLE items ADD COLUMN dropship_checked_at TEXT;
CREATE TABLE IF NOT EXISTS dropship_orders (
  id TEXT PRIMARY KEY,
  txn_id TEXT NOT NULL UNIQUE,
  item_id TEXT NOT NULL,
  owner_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  cj_order_id TEXT,
  cj_status TEXT,
  cost_usd REAL,
  tracking TEXT,
  carrier TEXT,
  error TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_try_at TEXT,
  checked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dropship_orders_status ON dropship_orders(status, next_try_at);
CREATE INDEX IF NOT EXISTS idx_dropship_orders_owner ON dropship_orders(owner_id, created_at);
