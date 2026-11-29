-- Identity verification (Stripe Identity) before the first withdrawal. Documents stay with Stripe; only the status is kept here.
ALTER TABLE users ADD COLUMN kyc_status TEXT;          -- NULL | pending | processing | verified | failed
ALTER TABLE users ADD COLUMN kyc_session_id TEXT;      -- Stripe VerificationSession id (vs_...)
ALTER TABLE users ADD COLUMN kyc_verified_at TEXT;
ALTER TABLE users ADD COLUMN kyc_error TEXT;           -- why the last attempt did not pass
