-- Optional stock per item: NULL = unlimited, 0 = sold out
ALTER TABLE items ADD COLUMN stock INTEGER;
