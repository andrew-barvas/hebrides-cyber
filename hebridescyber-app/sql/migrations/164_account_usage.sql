-- Migration 164: what each account uses in a month (CO-01, src/lib/accountUsage.ts).
--
--   usage_monthly    API calls and AI calls, one row an account, month and kind.
--                    Counts only: no address, key, prompt or answer.
--   count_usage()    adds to a count, in one statement, so calls at the same
--                    moment are all counted.
--   account_usage()  one month's figures. Scans and scan time are worked out
--                    from scans and scan_jobs each time, so there is no second
--                    copy to drift and a scan tried twice is one scan.
--
-- Months are UTC. Nothing here limits or charges anyone. Service role only.
--
-- Idempotent: safe to re-run.

create table if not exists public.usage_monthly (
  owner uuid not null references auth.users (id) on delete cascade,
  month date not null check (extract(day from month) = 1),
  kind text not null check (kind in ('api_call', 'ai_call')),
  uses bigint not null default 0 check (uses >= 0),
  first_at timestamptz not null default now(),
  primary key (owner, month, kind)
);
create index if not exists usage_monthly_first_at_idx on public.usage_monthly (first_at);
alter table public.usage_monthly enable row level security;
-- No policies on purpose: service role only.

create or replace function public.count_usage(p_owner uuid, p_kind text)
returns void
language sql
volatile
set search_path = public, pg_temp
as $$
  insert into public.usage_monthly (owner, month, kind, uses)
  values (p_owner, date_trunc('month', now() at time zone 'utc')::date, p_kind, 1)
  on conflict (owner, month, kind) do update set uses = usage_monthly.uses + 1;
$$;

-- counted_from is when we began counting calls for anyone. A month that ended
-- before it has null for calls, never a zero.
create or replace function public.account_usage(p_owner uuid, p_month date)
returns table (scans bigint, scan_seconds bigint, api_calls bigint, ai_calls bigint, counted_from timestamptz)
language sql
stable
set search_path = public, pg_temp
as $$
  with span as (
    select (date_trunc('month', p_month::timestamp) at time zone 'utc') as starts,
           ((date_trunc('month', p_month::timestamp) + interval '1 month') at time zone 'utc') as ends
  ), run as (
    -- Started scans only. Its scan row is reused when a scan is tried again.
    select s.started_at, s.completed_at
    from public.scans s, span
    where s.owner = p_owner and s.created_at >= span.starts and s.created_at < span.ends
      and (s.started_at is not null or s.status in ('running', 'completed', 'rechecked'))
  ), gone as (
    -- A deleted scan leaves its job behind, with no scan_id.
    select j.id
    from public.scan_jobs j, span
    where j.owner = p_owner and j.created_at >= span.starts and j.created_at < span.ends
      and j.scan_id is null and j.attempts > 0
  ), began as (
    select min(u.first_at) as at from public.usage_monthly u
  ), calls as (
    select coalesce(sum(u.uses) filter (where u.kind = 'api_call'), 0) as api,
           coalesce(sum(u.uses) filter (where u.kind = 'ai_call'), 0) as ai
    from public.usage_monthly u
    where u.owner = p_owner and u.month = date_trunc('month', p_month::timestamp)::date
  )
  select
    (select count(*) from run) + (select count(*) from gone),
    (select coalesce(round(sum(extract(epoch from completed_at - started_at)) filter (where completed_at >= started_at)), 0) from run)::bigint,
    case when began.at < span.ends then calls.api end::bigint,
    case when began.at < span.ends then calls.ai end::bigint,
    began.at
  from span, began, calls;
$$;

revoke all on function public.count_usage(uuid, text) from public, anon, authenticated;
revoke all on function public.account_usage(uuid, date) from public, anon, authenticated;
grant execute on function public.count_usage(uuid, text) to service_role;
grant execute on function public.account_usage(uuid, date) to service_role;
