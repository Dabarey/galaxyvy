-- Profile subscription (set in Edit Profile), retired plans and private recurring links
ALTER TABLE items ADD COLUMN profile_plan INTEGER NOT NULL DEFAULT 0;  -- the seller's "Subscribe" plan
ALTER TABLE items ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;        -- no new subscribers; existing ones continue
ALTER TABLE items ADD COLUMN is_private INTEGER NOT NULL DEFAULT 0;    -- recurring link not shown on profile/feed/Discover
