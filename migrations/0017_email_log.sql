-- A short record of each email the site sends (address masked), so delivery problems can be spotted. Kept 30 days.
CREATE TABLE IF NOT EXISTS email_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')), to_masked TEXT, subject TEXT, ok INTEGER NOT NULL, status INTEGER, error TEXT);
CREATE INDEX IF NOT EXISTS idx_email_log_at ON email_log(at);
