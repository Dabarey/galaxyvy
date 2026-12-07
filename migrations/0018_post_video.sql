-- Posts can show a video hosted elsewhere (YouTube, Vimeo, Google Drive, TikTok). Stored as "<provider>:<id>", never as raw HTML.
ALTER TABLE items ADD COLUMN video TEXT;
