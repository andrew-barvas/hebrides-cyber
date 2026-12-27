-- Migration 158: a free trial of Pro for one proved website (CO-02).
--
--   trials          who has had one, of which website, and whether we have
--                   emailed them that it is about to end. One an account and
--                   one a website, by the table's own keys.
--   start_trial()   records the trial and starts the plan together, or says why
--                   not: 'started', 'had_plan' or 'site_used'.
--   subscriptions.source can be 'trial', so it is never counted as paid.
--   monitored_targets_cap() gives a trial one site (src/lib/entitlements.ts).
--
-- The plan ends the way a given plan does (migration 149, src/lib/planEnd.ts).
-- Only the server reads the table or starts a trial.
--
-- Idempotent: safe to re-run.
alter table public.subscriptions drop constraint if exists subscriptions_source_check;
alter table public.subscriptions add constraint subscriptions_source_check
  check (source in ('stripe', 'admin', 'trial'));

create table if not exists public.trials (
  owner uuid primary key references auth.users (id) on delete cascade,
  site text not null unique,
  started_at timestamptz not null default now(),
  ends_on date not null,
  reminded_at timestamptz
);
alter table public.trials enable row level security;
-- No policies on purpose: service role only.

create or replace function public.start_trial(p_owner uuid, p_site text, p_plan text, p_ends_on date)
returns text
language plpgsql
volatile
set search_path = public, pg_temp
as $$
begin
  -- A row stays when a plan ends, so this is anyone who has ever had one.
  if exists (select 1 from public.subscriptions where owner = p_owner) then
    return 'had_plan';
  end if;
  insert into public.trials (owner, site, ends_on) values (p_owner, p_site, p_ends_on) on conflict do nothing;
  if not found then
    return case when exists (select 1 from public.trials where owner = p_owner) then 'had_plan' else 'site_used' end;
  end if;
  insert into public.subscriptions (owner, plan, status, source, plan_ends_on)
  values (p_owner, p_plan, 'active', 'trial', p_ends_on)
  on conflict (owner) do nothing;
  if not found then
    -- They paid at the same moment, so the trial wasn't used.
    delete from public.trials where owner = p_owner;
    return 'had_plan';
  end if;
  return 'started';
end;
$$;
revoke all on function public.start_trial(uuid, text, text, date) from public, anon, authenticated;
grant execute on function public.start_trial(uuid, text, text, date) to service_role;

create or replace function public.monitored_targets_cap(p_owner uuid)
returns integer
language sql
stable
as $$
  select coalesce(
    (
      select case when s.source = 'trial' then 1 else
        case s.plan
          when 'tier_a' then 15
          when 'agency' then 15
          when 'lookout_assured' then 10
          when 'lookout_essentials' then 3
          when 'pro' then 3
          when 'basic' then 1
          else 0
        end
      end
      from public.subscriptions s
      where s.owner = p_owner and s.status = 'active'
    ),
    0
  );
$$;
grant execute on function public.monitored_targets_cap(uuid) to authenticated;
