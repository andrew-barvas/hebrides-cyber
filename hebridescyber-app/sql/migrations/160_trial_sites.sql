-- Migration 160: a website gets one free trial a year, even if the account that
-- had it is deleted. The trials row (158) goes with the account, which let
-- someone delete their account and have another trial of the same website.
--
--   trial_sites     a SHA-256 of each website that has had a trial, and when it
--                   started. Nothing links it to an account, so it outlives one.
--                   src/scripts/cleanup-retention.ts deletes rows after 365 days.
--   start_trial()   as in 158, but also refuses a website found there
--                   ('site_used'), and remembers the one it starts.
--
-- Idempotent: safe to re-run.
create table if not exists public.trial_sites (
  site_hash text primary key check (site_hash ~ '^[0-9a-f]{64}$'),
  started_at timestamptz not null default now()
);
create index if not exists trial_sites_started_at_idx on public.trial_sites (started_at);
alter table public.trial_sites enable row level security;
-- No policies on purpose: service role only.

insert into public.trial_sites (site_hash, started_at)
select encode(sha256(convert_to(site, 'UTF8')), 'hex'), started_at from public.trials
on conflict (site_hash) do nothing;

create or replace function public.start_trial(p_owner uuid, p_site text, p_plan text, p_ends_on date)
returns text
language plpgsql
volatile
set search_path = public, pg_temp
as $$
declare
  v_hash text := encode(sha256(convert_to(p_site, 'UTF8')), 'hex');
begin
  -- A row stays when a plan ends, so this is anyone who has ever had one.
  if exists (select 1 from public.subscriptions where owner = p_owner) then
    return 'had_plan';
  end if;
  if exists (select 1 from public.trial_sites where site_hash = v_hash and started_at > now() - interval '365 days') then
    return 'site_used';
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
  insert into public.trial_sites (site_hash) values (v_hash)
  on conflict (site_hash) do update set started_at = excluded.started_at;
  return 'started';
end;
$$;
revoke all on function public.start_trial(uuid, text, text, date) from public, anon, authenticated;
grant execute on function public.start_trial(uuid, text, text, date) to service_role;
