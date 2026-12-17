-- 031: Referral program hardening after review (D-081).
-- 1. assign_friend_code: one friend code per referral, atomically. A second
--    concurrent call returns the code already linked instead of taking a new one.
-- 2. request_referral_payout: sums and moves exactly the rows it locked.
-- 3. pg_temp last in search_path of every security definer function.

create or replace function public.assign_friend_code(p_referral_id uuid)
returns table (id uuid, code text)
language plpgsql security definer set search_path = public, pg_temp as $$
declare
    v_existing uuid;
    v_user text;
    v_code record;
begin
    select r.friend_code_id, r.referred_user_id into v_existing, v_user
      from public.referrals r where r.id = p_referral_id for update;
    if not found then return; end if;
    if v_existing is not null then
        return query select c.id, c.code from public.referral_offer_codes c where c.id = v_existing;
        return;
    end if;
    select x.id, x.code into v_code from public.referral_offer_codes x
     where x.kind = 'friend_discount' and x.assigned_user_id is null
     order by x.created_at, x.id limit 1 for update skip locked;
    if not found then return; end if;
    update public.referral_offer_codes set assigned_user_id = v_user, assigned_at = now() where public.referral_offer_codes.id = v_code.id;
    update public.referrals set friend_code_id = v_code.id, updated_at = now() where public.referrals.id = p_referral_id;
    return query select v_code.id, v_code.code;
end $$;

create or replace function public.request_referral_payout(
    p_referrer_id uuid, p_method text, p_paypal_email text, p_min_cents integer
) returns table (payout_id uuid, amount_cents integer)
language plpgsql security definer set search_path = public, pg_temp as $$
declare
    v_ids uuid[];
    v_total integer;
    v_payout uuid;
begin
    select coalesce(array_agg(r.id), '{}'), coalesce(sum(r.amount_cents), 0) into v_ids, v_total
      from (select r2.id, r2.amount_cents from public.referral_rewards r2
             where r2.referrer_id = p_referrer_id and r2.status = 'available' and r2.kind = 'cash'
             for update) r;
    if v_total < p_min_cents then
        raise exception 'below_minimum';
    end if;
    insert into public.referral_payouts (referrer_id, amount_cents, method, paypal_email)
    values (p_referrer_id, v_total, p_method, p_paypal_email)
    returning id into v_payout;
    update public.referral_rewards
       set status = 'in_payout', payout_id = v_payout, updated_at = now()
     where public.referral_rewards.id = any(v_ids);
    return query select v_payout, v_total;
end $$;

alter function public.assign_referral_offer_code(text, text, text[]) set search_path = public, pg_temp;

revoke all on function public.assign_friend_code(uuid) from public, anon, authenticated;
grant execute on function public.assign_friend_code(uuid) to service_role;
revoke all on function public.request_referral_payout(uuid, text, text, integer) from public, anon, authenticated;
grant execute on function public.request_referral_payout(uuid, text, text, integer) to service_role;
