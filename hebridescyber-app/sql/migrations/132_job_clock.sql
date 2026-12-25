-- Migration 132: a dependable clock for scheduled jobs (PL-05).
--
-- GitHub runs our scheduled workflows hours late. With this, the database's own
-- scheduler calls the site every two minutes, and the site starts what is due
-- (src/lib/jobClock.ts).
--
--   job_clock          each workflow's latest turn, and whether it was started
--   claim_clock_job()  one caller may start each turn
--   job_clock_tick()   sends the signed call
--
-- Applying this starts nothing. The owner turns the clock on by scheduling
-- job_clock_tick() (docs/RUNBOOK.md, "Job clock"): it needs pg_cron, pg_net,
-- pgcrypto and a secret in Vault, none of which this touches.
--
-- Idempotent: safe to re-run.

create table if not exists public.job_clock (
  workflow text primary key,
  slot timestamptz not null,
  claimed_at timestamptz not null default now(),
  started_at timestamptz
);
alter table public.job_clock enable row level security;
-- No policies on purpose: service-role only.

-- True for the one caller that may start this turn. A turn claimed but never
-- marked as started (GitHub refused, or the site stopped halfway) is offered
-- again after a minute and a half, so the next tick can take it.
create or replace function public.claim_clock_job(p_workflow text, p_slot timestamptz)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.job_clock as c (workflow, slot) values (p_workflow, p_slot)
    on conflict (workflow) do update
      set slot = excluded.slot, claimed_at = now(), started_at = null
      where c.slot < excluded.slot
         or (c.slot = excluded.slot and c.started_at is null and c.claimed_at <= now() - interval '90 seconds');
  return found;
end;
$$;

revoke all on function public.claim_clock_job(text, timestamptz) from public, anon, authenticated;
grant execute on function public.claim_clock_job(text, timestamptz) to service_role;

-- The signed call. Only the signature leaves the database: pg_net keeps each
-- request in a table until it is sent, so the secret itself must not be in it.
-- Supabase keeps pgcrypto in the extensions schema.
create or replace function public.job_clock_tick()
returns bigint
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
  v_secret text;
  v_time text := extract(epoch from clock_timestamp())::bigint::text;
begin
  select decrypted_secret into v_secret from vault.decrypted_secrets where name = 'job_clock_secret';
  if v_secret is null then
    raise exception 'The Vault secret job_clock_secret is missing';
  end if;
  return net.http_post(
    url := 'https://www.hebridescyber.co.uk/api/clock/tick',
    body := '{}'::jsonb,
    headers := jsonb_build_object(
      'Content-Type', 'application/json',
      'X-Clock-Signature', 't=' || v_time || ',v1=' || encode(hmac(v_time || '.job-clock', v_secret, 'sha256'), 'hex')
    ),
    timeout_milliseconds := 30000
  );
end;
$$;

revoke all on function public.job_clock_tick() from public, anon, authenticated, service_role;
