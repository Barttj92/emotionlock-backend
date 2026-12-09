-- "Only count losing trades" for loss mode (D-078). Purely additive: new
-- columns with safe defaults, nothing existing changes. The backend writes
-- these in their own update calls, so code deployed before this migration
-- keeps working (the option is simply not saved until the columns exist).
--
--   loss_losing_only          the option itself (default off = net P&L)
--   pending_loss_losing_only  scheduled change for the next daily reset
--                             (turning the option off waits for midnight)
--   daily_losing_pnl          today's sum of losing trades (<= 0), restored
--                             after a restart like daily_net_pnl

ALTER TABLE public.purchases
    ADD COLUMN IF NOT EXISTS loss_losing_only         boolean       NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS pending_loss_losing_only boolean,
    ADD COLUMN IF NOT EXISTS daily_losing_pnl         numeric(14,2);
