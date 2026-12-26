-- Migration 137: how often a subscription is billed, so Lookout counts in monthly
-- revenue (src/lib/revenueMetrics.ts). Set by the Stripe webhook from the price.
-- Null: not recorded, or a period we don't sell. The admin page counts those apart.
--
-- Idempotent: safe to re-run.

alter table public.subscriptions add column if not exists billing_period text;
alter table public.subscriptions drop constraint if exists subscriptions_billing_period_check;
alter table public.subscriptions add constraint subscriptions_billing_period_check
  check (billing_period is null or billing_period in ('monthly', 'quarterly', 'annual'));
