-- Automatic payouts with Stripe Connect (Express accounts) for sellers in the US, UK, Canada, EEA and Switzerland.
ALTER TABLE users ADD COLUMN stripe_account_id TEXT;
ALTER TABLE users ADD COLUMN stripe_account_country TEXT;
ALTER TABLE users ADD COLUMN stripe_payouts_ready INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN auto_payout INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN auto_payout_error TEXT;
ALTER TABLE users ADD COLUMN auto_payout_error_at TEXT;
CREATE INDEX idx_users_connect ON users(stripe_payouts_ready, auto_payout) WHERE stripe_account_id IS NOT NULL;
