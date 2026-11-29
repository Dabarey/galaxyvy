-- Stripe Connect destination charges: the creator's connected account that received the money
ALTER TABLE transactions ADD COLUMN dest_account TEXT;
ALTER TABLE subscriptions ADD COLUMN dest_account TEXT;
