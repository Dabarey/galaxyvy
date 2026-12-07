-- Fast lookups for the daily clean-up of photos and videos nobody uses any more
CREATE INDEX IF NOT EXISTS idx_items_image_key ON items(image_key);
CREATE INDEX IF NOT EXISTS idx_items_video ON items(video);
CREATE INDEX IF NOT EXISTS idx_users_avatar_key ON users(avatar_key);
CREATE INDEX IF NOT EXISTS idx_media_created ON media(created_at);
CREATE INDEX IF NOT EXISTS idx_transactions_item ON transactions(item_id);
