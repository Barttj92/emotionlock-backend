-- 025: notification permission reported by the iOS app (build 2.19 on).
-- From 2.19 the app registers for a device token also when the user declined
-- notifications (the background lock push does not need that permission). A
-- device_token therefore no longer means "notifications allowed". The app now
-- sends notificationsAllowed with /register-device; null = older build, where a
-- token still implies permission. Used by the lock reminder (mail fallback when
-- pushes are invisible), the Command Center push audience and send-push.
-- Additive and nullable: no existing data changes.
alter table public.purchases
  add column if not exists notifications_allowed boolean;
