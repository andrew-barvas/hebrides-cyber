-- Migration 093: Threat Watch evaluation queue and run watermark (E-80
-- phase 2, docs/THREAT-WATCH.md §10.1–§10.3).
--
--   threat_eval_jobs   the queue src/scripts/run-threat-watch.ts drains,
--                      claimed with FOR UPDATE SKIP LOCKED like scan_jobs.
--                      kind 'owner' re-evaluates one account; 'threat_version'
--                      fans a newly published version out to every account.
--                      The job key (kind, owner, threat, version, input_hash)
--                      is unique (job_key), so a double enqueue collapses.
--   threat_watch_runs  one row per scheduled job: when it last succeeded.
--                      The watermark replaces fixed look-backs, so a run
--                      GitHub skipped is covered by the next one, and the
--                      daily staleness check alerts when it is too old.
--
-- Both are service-role only (§6.4): RLS on, no policies, and the claim
-- function is not executable by signed-in users or anon.
--
-- Idempotent — safe to re-run.

create table if not exists public.threat_eval_jobs (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('owner', 'threat_version')),
  owner uuid references auth.users (id) on delete cascade,
  threat_id uuid references public.threats (id) on delete cascade,
  catalogue_version integer,
  -- What triggered the job ("sweep:<time>", "scan:<id>", ...): part of the key.
  input_hash text not null default '' check (length(input_hash) <= 200),
  -- The job key, kind|owner|threat|version|input_hash, written by
  -- src/lib/threatWatch/queue.ts: unique, so a double enqueue collapses.
  job_key text not null unique check (length(job_key) <= 400),
  status text not null default 'pending' check (status in ('pending', 'running', 'done', 'failed')),
  attempts integer not null default 0,
  claimed_by text check (length(claimed_by) <= 100),
  claimed_at timestamptz,
  finished_at timestamptz,
  last_error text check (length(last_error) <= 1000),
  created_at timestamptz not null default now(),
  constraint threat_eval_jobs_shape check (
    (kind = 'owner' and owner is not null)
    or (kind = 'threat_version' and threat_id is not null and catalogue_version is not null)
  )
);

create index if not exists threat_eval_jobs_status_idx on public.threat_eval_jobs (status, created_at);

create table if not exists public.threat_watch_runs (
  job text primary key check (job ~ '^[a-z_]{2,40}$'),
  last_success_at timestamptz,
  last_started_at timestamptz,
  last_error text check (length(last_error) <= 1000),
  updated_at timestamptz not null default now()
);

alter table public.threat_eval_jobs enable row level security;
alter table public.threat_watch_runs enable row level security;
-- No policies on purpose: service-role only.

-- claim_threat_eval_jobs(): atomically take up to p_limit pending jobs (and
-- any left 'running' for over 30 minutes by a run that died), mark them
-- running and return them. SKIP LOCKED lets two runs drain side by side
-- without taking the same job.
create or replace function public.claim_threat_eval_jobs(p_worker text, p_limit integer)
returns setof public.threat_eval_jobs
language plpgsql
as $$
begin
  return query
    update public.threat_eval_jobs j
    set status = 'running', claimed_at = now(), claimed_by = left(p_worker, 100), attempts = j.attempts + 1
    where j.id in (
      select q.id from public.threat_eval_jobs q
      where q.status = 'pending'
         or (q.status = 'running' and q.claimed_at < now() - interval '30 minutes')
      order by q.created_at
      for update skip locked
      limit greatest(1, least(p_limit, 500))
    )
    returning j.*;
end;
$$;

revoke all on function public.claim_threat_eval_jobs(text, integer) from public;
revoke all on function public.claim_threat_eval_jobs(text, integer) from anon, authenticated;
grant execute on function public.claim_threat_eval_jobs(text, integer) to service_role;
