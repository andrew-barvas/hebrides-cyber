-- Migration 155: weekly totals of who checks, signs up, proves a site and pays (CM-10).
--
--   free_check_days      how many free checks finished each day. A date and a
--                        number: no site, address or person.
--   count_free_check()   adds one to today.
--   weekly_funnel()      four totals for a period, counts only.
--
-- Only the service role can read or call any of it.
--
-- Idempotent: safe to re-run.
create table if not exists public.free_check_days (
  day date primary key,
  checks integer not null default 0 check (checks >= 0)
);
alter table public.free_check_days enable row level security;
-- No policies on purpose: service role only.

-- Marks when counting began, so a week before it is "not counted", never 0.
insert into public.free_check_days (day)
select (now() at time zone 'utc')::date
where not exists (select 1 from public.free_check_days)
on conflict (day) do nothing;

create or replace function public.count_free_check()
returns void
language sql
volatile
set search_path = public, pg_temp
as $$
  insert into public.free_check_days as d (day, checks)
  values ((now() at time zone 'utc')::date, 1)
  on conflict (day) do update set checks = d.checks + 1;
$$;

-- Accounts are counted the first time they prove a site or pay, so an agency
-- adding fifty sites is one, and changing plan isn't a new customer. "First"
-- means first in the activity log, which keeps a year. Our own admin accounts
-- are left out. free_checks is null when counting began after p_from.
create or replace function public.weekly_funnel(p_from timestamptz, p_to timestamptz)
returns table (free_checks bigint, sign_ups bigint, first_proofs bigint, first_payments bigint)
language sql
stable
set search_path = public, pg_temp
as $$
  with firsts as (
    select a.action, coalesce(a.owner, a.actor) as account, min(a.created_at) as at
    from public.audit_logs a
    where a.action in ('domain_verification.succeeded', 'stripe.checkout.completed')
      and coalesce(a.owner, a.actor) is not null
      -- A checkout that switched nothing on (stripe/webhook.ts).
      and not (coalesce(a.metadata, '{}'::jsonb) ?| array['plan_missing', 'subscription_ended'])
      and a.created_at < p_to
    group by 1, 2
  ), counted as (
    select f.action from firsts f
    join public.users u on u.id = f.account and not u.is_admin
    where f.at >= p_from
  )
  select
    case when (select min(day) from public.free_check_days) <= (p_from at time zone 'utc')::date
      then (select coalesce(sum(checks), 0) from public.free_check_days
            where day >= (p_from at time zone 'utc')::date and day < (p_to at time zone 'utc')::date)
    end::bigint,
    (select count(*) from public.users where not is_admin and created_at >= p_from and created_at < p_to),
    (select count(*) from counted where action = 'domain_verification.succeeded'),
    (select count(*) from counted where action = 'stripe.checkout.completed');
$$;

revoke all on function public.count_free_check() from public, anon, authenticated;
revoke all on function public.weekly_funnel(timestamptz, timestamptz) from public, anon, authenticated;
grant execute on function public.count_free_check() to service_role;
grant execute on function public.weekly_funnel(timestamptz, timestamptz) to service_role;
