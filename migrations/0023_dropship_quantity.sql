-- Dropship: buy more than one in a single order (one parcel)
ALTER TABLE orders ADD COLUMN quantity INTEGER NOT NULL DEFAULT 1;
ALTER TABLE dropship_orders ADD COLUMN quantity INTEGER NOT NULL DEFAULT 1;
