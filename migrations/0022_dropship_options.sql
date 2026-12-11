-- Dropship: buyers choose a size/colour (CJ variant)
ALTER TABLE items ADD COLUMN dropship_variants TEXT;
ALTER TABLE orders ADD COLUMN option_vid TEXT;
ALTER TABLE orders ADD COLUMN option_name TEXT;
ALTER TABLE dropship_orders ADD COLUMN vid TEXT;
ALTER TABLE dropship_orders ADD COLUMN option_name TEXT;
