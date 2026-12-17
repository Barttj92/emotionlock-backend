-- 029: Trustpilot as a review source (D-080).
-- Additive only. Adds 'trustpilot' to the allowed sources and an optional
-- source_url so a card can link to the original review (e.g. on Trustpilot).
ALTER TABLE reviews DROP CONSTRAINT IF EXISTS reviews_source_check;
ALTER TABLE reviews ADD CONSTRAINT reviews_source_check
  CHECK (source IS NULL OR source IN ('website', 'app_store', 'email', 'whatsapp', 'instagram', 'tiktok', 'x', 'reddit', 'discord', 'in_app', 'trustpilot'));
ALTER TABLE reviews ADD COLUMN IF NOT EXISTS source_url text
  CHECK (source_url IS NULL OR (source_url ~ '^https://' AND char_length(source_url) <= 300));
