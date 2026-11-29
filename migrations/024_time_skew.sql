-- Stores the confirmed MetaKit time offset per MT5 account, so a restart starts
-- from it instead of from 0 (D-071). Read and written by getMetaTimeSkewMs in
-- index.js in their own calls. time_skew_account_id ties the value to one
-- account: after a switch to another MT5 account the stored value is ignored.
alter table public.purchases
    add column if not exists time_skew_ms integer,
    add column if not exists time_skew_account_id text;
