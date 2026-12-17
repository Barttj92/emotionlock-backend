-- 030: Referral program (D-081). Friends get a discount code by mail when their
-- trial starts, the referrer earns EUR 5 (or a free month) per friend who buys
-- the MT5 Activation, after a 14-day refund window. Everything lives behind
-- REFERRALS_ENABLED in the backend; these tables are inert until then.
--
-- All tables: RLS on, no policies. Only the service role (backend, website API
-- routes) reads or writes them. user_id values are stored lowercase.

create table if not exists public.referrers (
    id          uuid primary key default gen_random_uuid(),
    user_id     text not null unique,
    email       text not null,
    first_name  text,
    code        text not null unique check (code ~ '^EL-[A-Z0-9]{3,12}$'),
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);

create table if not exists public.referral_offer_codes (
    id                uuid primary key default gen_random_uuid(),
    kind              text not null check (kind in ('friend_discount', 'free_month')),
    -- Apple offer reference name. A customer can redeem one code per offer,
    -- so free-month codes are spread over several offers.
    offer_name        text not null,
    code              text not null unique,
    assigned_user_id  text,
    assigned_at       timestamptz,
    created_at        timestamptz not null default now()
);
create index if not exists referral_offer_codes_free_idx
    on public.referral_offer_codes (kind, offer_name) where assigned_user_id is null;

create table if not exists public.referrals (
    id                   uuid primary key default gen_random_uuid(),
    referrer_id          uuid not null references public.referrers(id) on delete cascade,
    referred_user_id     text not null unique,
    matched_source       text,
    status               text not null default 'signed_up'
                         check (status in ('signed_up', 'trial_started', 'purchased', 'qualified', 'void')),
    void_reason          text,
    friend_code_id       uuid references public.referral_offer_codes(id),
    friend_mail_sent_at  timestamptz,
    trial_started_at     timestamptz,
    purchased_at         timestamptz,
    qualified_at         timestamptz,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now()
);
create index if not exists referrals_referrer_idx on public.referrals (referrer_id);

create table if not exists public.referral_payouts (
    id            uuid primary key default gen_random_uuid(),
    referrer_id   uuid not null references public.referrers(id) on delete cascade,
    amount_cents  integer not null check (amount_cents > 0),
    method        text not null check (method in ('paypal', 'bank')),
    paypal_email  text,
    status        text not null default 'requested' check (status in ('requested', 'paid', 'rejected')),
    note          text,
    requested_at  timestamptz not null default now(),
    handled_at    timestamptz
);
create index if not exists referral_payouts_referrer_idx on public.referral_payouts (referrer_id);

create table if not exists public.referral_rewards (
    id             uuid primary key default gen_random_uuid(),
    referrer_id    uuid not null references public.referrers(id) on delete cascade,
    referral_id    uuid not null unique references public.referrals(id) on delete cascade,
    kind           text not null default 'cash' check (kind in ('cash', 'month')),
    amount_cents   integer not null default 500,
    status         text not null default 'pending'
                   check (status in ('pending', 'available', 'in_payout', 'paid', 'month_sent', 'void')),
    available_at   timestamptz not null,
    payout_id      uuid references public.referral_payouts(id),
    month_code_id  uuid references public.referral_offer_codes(id),
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now()
);
create index if not exists referral_rewards_referrer_idx on public.referral_rewards (referrer_id);
create index if not exists referral_rewards_due_idx on public.referral_rewards (available_at) where status = 'pending';

create table if not exists public.referral_login_tokens (
    token_hash  text primary key,
    user_id     text not null,
    expires_at  timestamptz not null,
    used_at     timestamptz,
    created_at  timestamptz not null default now()
);

alter table public.referrers             enable row level security;
alter table public.referral_offer_codes  enable row level security;
alter table public.referrals             enable row level security;
alter table public.referral_payouts      enable row level security;
alter table public.referral_rewards      enable row level security;
alter table public.referral_login_tokens enable row level security;

-- Hand out one unused offer code, atomically (two trials starting at the same
-- second never get the same code). p_exclude_offers: offers this user already
-- received a code for (Apple allows one redemption per offer per customer).
create or replace function public.assign_referral_offer_code(
    p_kind text, p_user_id text, p_exclude_offers text[] default '{}'
) returns table (id uuid, code text, offer_name text)
language plpgsql security definer set search_path = public as $$
begin
    return query
    update public.referral_offer_codes c
       set assigned_user_id = lower(p_user_id), assigned_at = now()
     where c.id = (
            select x.id from public.referral_offer_codes x
             where x.kind = p_kind
               and x.assigned_user_id is null
               and not (x.offer_name = any(coalesce(p_exclude_offers, '{}')))
             order by x.created_at, x.id
             limit 1
             for update skip locked)
    returning c.id, c.code, c.offer_name;
end $$;

-- Move all available cash rewards of a referrer into one payout request, but
-- only when they add up to at least p_min_cents. Atomic, so a double click can
-- never pay the same reward twice.
create or replace function public.request_referral_payout(
    p_referrer_id uuid, p_method text, p_paypal_email text, p_min_cents integer
) returns table (payout_id uuid, amount_cents integer)
language plpgsql security definer set search_path = public as $$
declare
    v_total integer;
    v_payout uuid;
begin
    perform 1 from public.referral_rewards r
     where r.referrer_id = p_referrer_id and r.status = 'available' and r.kind = 'cash'
     for update;
    select coalesce(sum(r.amount_cents), 0) into v_total
      from public.referral_rewards r
     where r.referrer_id = p_referrer_id and r.status = 'available' and r.kind = 'cash';
    if v_total < p_min_cents then
        raise exception 'below_minimum';
    end if;
    insert into public.referral_payouts (referrer_id, amount_cents, method, paypal_email)
    values (p_referrer_id, v_total, p_method, p_paypal_email)
    returning id into v_payout;
    update public.referral_rewards r
       set status = 'in_payout', payout_id = v_payout, updated_at = now()
     where r.referrer_id = p_referrer_id and r.status = 'available' and r.kind = 'cash';
    return query select v_payout, v_total;
end $$;

revoke all on function public.assign_referral_offer_code(text, text, text[]) from public, anon, authenticated;
revoke all on function public.request_referral_payout(uuid, text, text, integer) from public, anon, authenticated;
grant execute on function public.assign_referral_offer_code(text, text, text[]) to service_role;
grant execute on function public.request_referral_payout(uuid, text, text, integer) to service_role;
