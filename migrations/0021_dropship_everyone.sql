-- Dropshipping for every seller: each seller connects their own CJdropshipping account
ALTER TABLE users ADD COLUMN cj_key_enc TEXT;
ALTER TABLE users ADD COLUMN cj_token TEXT;
ALTER TABLE users ADD COLUMN cj_token_exp INTEGER;
ALTER TABLE users ADD COLUMN cj_auto_pay INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN cj_daily_cap REAL NOT NULL DEFAULT 200;
ALTER TABLE users ADD COLUMN dropship_paused INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_dropship_orders_txn_status ON dropship_orders(status, created_at);
