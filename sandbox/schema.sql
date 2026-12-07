-- GalaxyVy Pay sandbox (TEST MODE). Separate database: galaxyvy-pay-sandbox
CREATE TABLE IF NOT EXISTS merchants (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, pass_hash TEXT NOT NULL, salt TEXT NOT NULL, business_name TEXT NOT NULL, sk_hash TEXT, sk_last4 TEXT, pk TEXT, created_at TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS idx_merchants_sk ON merchants(sk_hash);
CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, merchant_id TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS payments (id TEXT PRIMARY KEY, merchant_id TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, description TEXT, customer_email TEXT, return_url TEXT,
  status TEXT NOT NULL, client_secret TEXT NOT NULL, source TEXT, card_brand TEXT, card_last4 TEXT, otp_ref TEXT, decline_code TEXT, auth_code TEXT,
  fee_minor INTEGER, refunded_minor INTEGER DEFAULT 0, paid_at TEXT, available_at TEXT, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_payments_merchant ON payments(merchant_id, created_at);
CREATE TABLE IF NOT EXISTS card_tokens (token TEXT PRIMARY KEY, payment_id TEXT NOT NULL, brand TEXT, last4 TEXT, exp_month INTEGER, exp_year INTEGER, sealed TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, used_at TEXT);
CREATE TABLE IF NOT EXISTS ledger (id TEXT PRIMARY KEY, txn_group TEXT NOT NULL, merchant_id TEXT NOT NULL, payment_id TEXT, account TEXT NOT NULL, amount_minor INTEGER NOT NULL, currency TEXT NOT NULL, kind TEXT NOT NULL, available_at TEXT, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_ledger_merchant ON ledger(merchant_id, created_at);
CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, merchant_id TEXT, type TEXT NOT NULL, payment_id TEXT, data TEXT, created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_events_merchant ON events(merchant_id, created_at);
CREATE TABLE IF NOT EXISTS rate (k TEXT PRIMARY KEY, n INTEGER NOT NULL, exp INTEGER NOT NULL);
