-- Self-referral protection: bank fingerprints on withdrawals, a warning for the admin, and a record of blocked referral links
ALTER TABLE withdrawals ADD COLUMN bank_fp TEXT;
ALTER TABLE withdrawals ADD COLUMN holder_fp TEXT;
ALTER TABLE withdrawals ADD COLUMN flag TEXT;
ALTER TABLE users ADD COLUMN ref_blocked TEXT;
CREATE INDEX IF NOT EXISTS idx_withdrawals_bank_fp ON withdrawals(bank_fp);
CREATE INDEX IF NOT EXISTS idx_withdrawals_holder_fp ON withdrawals(holder_fp);
