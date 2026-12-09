-- 026: which app version each user runs.
-- The iOS app already sends X-App-Version (CFBundleShortVersionString) on every
-- /status poll since the loss-mode build. The backend now stores it, throttled
-- together with last_seen_at. Null = user not seen since this deploy, or a very
-- old build without the header. Additive and nullable: no existing data changes.
alter table public.purchases
  add column if not exists app_version text,
  add column if not exists app_version_seen_at timestamptz;
