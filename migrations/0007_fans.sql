-- Posts (photos with no price) and subscriber-only posts
ALTER TABLE items ADD COLUMN is_post INTEGER NOT NULL DEFAULT 0;
ALTER TABLE items ADD COLUMN fans_only INTEGER NOT NULL DEFAULT 0;
-- The VyCheckout account that subscribed (when signed in), so fans can see locked posts
ALTER TABLE subscriptions ADD COLUMN payer_user_id TEXT;
CREATE INDEX idx_subs_payer_user ON subscriptions(payer_user_id, owner_id);
CREATE INDEX idx_subs_owner_email ON subscriptions(owner_id, payer_email COLLATE NOCASE);
