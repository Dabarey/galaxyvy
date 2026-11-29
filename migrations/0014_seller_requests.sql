-- Bank-transfer sellers ask first; an admin approves (payout_mode: manual_pending -> manual / manual_rejected)
ALTER TABLE users ADD COLUMN payout_note TEXT;
ALTER TABLE users ADD COLUMN payout_requested_at TEXT;
