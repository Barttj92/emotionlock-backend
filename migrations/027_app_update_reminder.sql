-- 027: mail users who opened the app in the last 30 days but still run an
-- older version more than 30 days after the newest version appeared.

create table if not exists public.app_releases (
  version text primary key,
  first_seen_at timestamptz not null default now()
);
alter table public.app_releases enable row level security;

create or replace function public.app_version_sort_key(v text)
returns int[] language sql immutable as $$
  select case when v ~ '^\d+(\.\d+)*$' then string_to_array(v, '.')::int[] else null end
$$;

create or replace view public.app_latest_release with (security_invoker = true) as
  select version, first_seen_at
  from public.app_releases
  where public.app_version_sort_key(version) is not null
  order by public.app_version_sort_key(version) desc
  limit 1;
revoke all on public.app_latest_release from anon, authenticated;

create or replace function public.track_app_release()
returns trigger language plpgsql security definer set search_path = public as $$
declare inserted int;
begin
  if new.app_version is not null and new.app_version is distinct from old.app_version then
    insert into public.app_releases(version) values (new.app_version)
      on conflict (version) do nothing;
    get diagnostics inserted = row_count;
    if inserted > 0 and new.app_version = (select version from public.app_latest_release) then
      delete from public.email_automation_runs r
      using public.email_automations a
      where r.automation_id = a.id and a.key = 'U1_app_update_reminder';
    end if;
  end if;
  return new;
end $$;

drop trigger if exists trg_track_app_release on public.purchases;
create trigger trg_track_app_release
  after update of app_version on public.purchases
  for each row execute function public.track_app_release();

insert into public.email_templates (key, name, subject, html_body, text_body)
values
('app_update_reminder_en', 'Update reminder (EN)', 'A newer EmotionLock version is waiting for you',
'<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#202124;font-size:14.5px;line-height:1.6">
<p>Hi {{first_name}},</p>
<p>Quick one: you are still on an older version of EmotionLock, while a newer one has been in the App Store for over a month.</p>
<p>The new version has the latest fixes and makes sure your trade limit and app blocking keep working reliably. Updating takes a few seconds and keeps all your settings.</p>
<p><a href="https://apps.apple.com/app/emotionlock/id6761029186" style="display:inline-block;background:#141415;color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:10px;font-weight:600">Update in the App Store</a></p>
<p>Tip: turn on automatic updates in Settings, App Store, App Updates, then you never miss one.</p>
<p>Something not working after the update? Just reply to this email. I read every message myself.</p>
<p style="margin-top:26px"><img src="https://emotionlock.app/bart.jpg" width="54" height="54" alt="Bart Janssen" style="border-radius:50%;display:block;margin:0 0 10px"></p><p>Bart<br><span style="color:#6b7280">Founder, EmotionLock<br>bart@emotionlock.app</span></p></div>',
'Hi {{first_name}},

Quick one: you are still on an older version of EmotionLock, while a newer one has been in the App Store for over a month.

The new version has the latest fixes and makes sure your trade limit and app blocking keep working reliably. Updating takes a few seconds and keeps all your settings.

Update: https://apps.apple.com/app/emotionlock/id6761029186

Tip: turn on automatic updates in Settings, App Store, App Updates, then you never miss one.

Something not working after the update? Just reply to this email. I read every message myself.

Bart
Founder, EmotionLock
bart@emotionlock.app'),
('app_update_reminder_nl', 'Update-herinnering (NL)', 'Er staat een nieuwere versie van EmotionLock voor je klaar',
'<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#202124;font-size:14.5px;line-height:1.6">
<p>Hoi {{first_name}},</p>
<p>Even kort: je gebruikt nog een oudere versie van EmotionLock, terwijl er al ruim een maand een nieuwere in de App Store staat.</p>
<p>De nieuwe versie heeft de laatste verbeteringen en zorgt dat je tradelimiet en app-blokkering betrouwbaar blijven werken. Updaten duurt een paar seconden en je instellingen blijven gewoon staan.</p>
<p><a href="https://apps.apple.com/app/emotionlock/id6761029186" style="display:inline-block;background:#141415;color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:10px;font-weight:600">Updaten in de App Store</a></p>
<p>Tip: zet automatische updates aan via Instellingen, App Store, App-updates, dan mis je er nooit meer een.</p>
<p>Werkt er iets niet na de update? Reageer gewoon op deze mail. Ik lees elk bericht zelf.</p>
<p style="margin-top:26px"><img src="https://emotionlock.app/bart.jpg" width="54" height="54" alt="Bart Janssen" style="border-radius:50%;display:block;margin:0 0 10px"></p><p>Bart<br><span style="color:#6b7280">Oprichter, EmotionLock<br>bart@emotionlock.app</span></p></div>',
'Hoi {{first_name}},

Even kort: je gebruikt nog een oudere versie van EmotionLock, terwijl er al ruim een maand een nieuwere in de App Store staat.

De nieuwe versie heeft de laatste verbeteringen en zorgt dat je tradelimiet en app-blokkering betrouwbaar blijven werken. Updaten duurt een paar seconden en je instellingen blijven gewoon staan.

Updaten: https://apps.apple.com/app/emotionlock/id6761029186

Tip: zet automatische updates aan via Instellingen, App Store, App-updates, dan mis je er nooit meer een.

Werkt er iets niet na de update? Reageer gewoon op deze mail. Ik lees elk bericht zelf.

Bart
Oprichter, EmotionLock
bart@emotionlock.app')
on conflict (key) do nothing;

insert into public.email_automations
  (key, name, description, stage, priority, kind, match_sql, condition, action_type,
   template_id, template_id_nl, once_per_contact, is_active)
select 'U1_app_update_reminder',
  'Update-herinnering: >1 maand op oude versie',
  'Users die de app de afgelopen 30 dagen openden maar nog op een oudere versie zitten, terwijl de nieuwste versie al meer dan 30 dagen bestaat. Eén keer per release (een nieuwe release zet de runs terug).',
  'retention', 80, 'transactional',
  $m$exists (
  select 1
  from public.purchases p, public.app_latest_release lr
  where lower(p.user_id::text) = s.keychain_uid
    and p.last_seen_at > now() - interval '30 days'
    and p.app_version is not null
    and public.app_version_sort_key(p.app_version) < public.app_version_sort_key(lr.version)
    and lr.first_seen_at < now() - interval '30 days'
)$m$,
  '{}'::jsonb, 'send_template',
  (select id from public.email_templates where key = 'app_update_reminder_en'),
  (select id from public.email_templates where key = 'app_update_reminder_nl'),
  true, false
where not exists (select 1 from public.email_automations where key = 'U1_app_update_reminder');
