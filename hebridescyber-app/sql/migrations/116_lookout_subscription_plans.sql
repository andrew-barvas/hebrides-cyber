-- 116: let the database store the two Lookout plans.
--
-- Checkout sells lookout_essentials and lookout_assured (src/lib/planAccess.ts,
-- SUBSCRIPTION_PLANS), but the last rule on subscriptions.plan (052) allowed only
-- the scanner plans. The Stripe webhook's write was refused, so a customer could
-- pay for Lookout and have no plan. tests/db/subscriptionPlans.db.test.ts keeps
-- the two lists together.
--
-- Only widens what is allowed: no existing row can break it.
-- Idempotent: safe to re-run.

alter table public.subscriptions drop constraint if exists subscriptions_plan_check;
alter table public.subscriptions add constraint subscriptions_plan_check
  check (plan in ('basic', 'pro', 'agency', 'tier_a', 'lookout_essentials', 'lookout_assured'));
