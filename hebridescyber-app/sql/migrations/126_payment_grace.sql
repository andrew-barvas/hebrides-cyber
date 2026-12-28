-- Migration 126: a failed payment keeps the plan on for a few days
-- (src/lib/paymentGrace.ts).
--
--   subscriptions.grace_until   set when a payment fails; cleared when one
--                               succeeds
--
-- The row stays 'active' until then, so everything that asks whether a plan is
-- active (planAccess.ts, monitored_targets_cap(), the schedulers) needs no
-- change. The scan scheduler then marks it 'past_due'. Once that has happened
-- the old date stays, so Stripe's later retries can't start a second period.
--
-- Idempotent: safe to re-run.

alter table public.subscriptions add column if not exists grace_until timestamptz;
create index if not exists subscriptions_grace_until_idx on public.subscriptions (grace_until) where grace_until is not null;
