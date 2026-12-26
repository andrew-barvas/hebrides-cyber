-- Migration 148: a plan given by an admin can have a last day
-- (src/lib/planEnd.ts), so a beta place or pilot ends by itself.
--
--   subscriptions.plan_ends_on   the last day it runs, UK time; null for no end
--
-- The row stays 'active' through that day, so everything that asks whether a
-- plan is active needs no change. The scan scheduler then marks it
-- 'cancelled'. Only source 'admin' is ended this way, never a paid plan.
--
-- Idempotent: safe to re-run.

alter table public.subscriptions add column if not exists plan_ends_on date;
create index if not exists subscriptions_plan_ends_on_idx on public.subscriptions (plan_ends_on) where plan_ends_on is not null;
