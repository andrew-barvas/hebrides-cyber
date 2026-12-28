-- 108: retry a scan that failed for a temporary reason, and tell the owner once
-- when it finally fails (S2; src/lib/scanFailure.ts, src/lib/scanJobFailure.ts).
--
--   run_after              don't claim before this time (null = now)
--   retry_count            automatic retries so far, at most 2. Not `attempts`,
--                          which also counts admin retries.
--   no_auto_retry          set before any offensive-only tool starts. Such a job
--                          is never put back in the queue by a machine.
--   scan_created_by_worker scan_id was filled in by the worker, so this is still
--                          a scheduled job. Without it a job claimed a second
--                          time looks on-demand and runs the "safe" profile.
--   failure_code           why it finally failed; null on anything older
--   failure_notified_at    when the owner's one email was claimed
--
-- Idempotent: safe to re-run.

alter table public.scan_jobs
  add column if not exists run_after timestamptz,
  add column if not exists retry_count integer not null default 0,
  add column if not exists no_auto_retry boolean not null default false,
  add column if not exists scan_created_by_worker boolean not null default false,
  add column if not exists failure_code text,
  add column if not exists failure_notified_at timestamptz;

-- The return type gains columns, which CREATE OR REPLACE can't do (42P13).
drop function if exists public.claim_scan_job(text);

create or replace function public.claim_scan_job(worker_id text)
returns table (id uuid, owner uuid, target_url text, scan_id uuid, scan_profile text, scan_created_by_worker boolean, retry_count integer)
language plpgsql
as $$
declare
  next_id uuid;
begin
  select scan_jobs.id into next_id
  from public.scan_jobs
  where scan_jobs.status = 'pending'
    and (scan_jobs.run_after is null or scan_jobs.run_after <= now())
  order by scan_jobs.created_at
  for update skip locked
  limit 1;

  if next_id is null then
    return;
  end if;

  return query
    update public.scan_jobs
    set status = 'running', claimed_at = now(), claimed_by = worker_id, attempts = attempts + 1
    where scan_jobs.id = next_id
    returning scan_jobs.id, scan_jobs.owner, scan_jobs.target_url, scan_jobs.scan_id, scan_jobs.scan_profile, scan_jobs.scan_created_by_worker, scan_jobs.retry_count;
end;
$$;

-- As 041, with the same two limits as any other retry: a job marked
-- no_auto_retry, or already retried twice, fails instead of running again.
-- The next worker run sends its email. Returns how many went back in the queue.
create or replace function public.reset_stale_scan_jobs()
returns integer
language sql
as '
  with stale as (
    update public.scan_jobs
    set status = case when no_auto_retry or retry_count >= 2 then ''failed'' else ''pending'' end,
        failure_code = case when no_auto_retry then ''test_not_repeated'' when retry_count >= 2 then ''temporary'' end,
        last_error = ''The worker running this scan stopped before it finished.'',
        retry_count = case when no_auto_retry or retry_count >= 2 then retry_count else retry_count + 1 end,
        run_after = null,
        claimed_at = null,
        claimed_by = null
    where status = ''running''
      and claimed_at < now() - interval ''390 minutes''
    returning id, scan_id, status
  ),
  reset_scans as (
    update public.scans
    set status = case when stale.status = ''failed'' then ''failed'' else ''queued'' end
    from stale
    where scans.id = stale.scan_id
      and scans.status = ''running''
    returning scans.id
  )
  select count(*)::integer from stale where status = ''pending''
';
