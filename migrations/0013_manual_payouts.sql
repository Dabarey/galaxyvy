-- Creators in countries Stripe Connect doesn't support: sales collect on GalaxyVy and are paid out by bank transfer
ALTER TABLE users ADD COLUMN payout_mode TEXT;
ALTER TABLE users ADD COLUMN payout_country TEXT;
