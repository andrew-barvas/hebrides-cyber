-- Migration 120: "Check it's fixed" for one deep check's finding, run by the tool
-- that found it and not by the site's whole scan (src/lib/findingRecheck.ts).
--
--   retest_check_ids  the finding's own check id first, then the id of anything
--                     else that reported the same problem. Null on every other job.
--   retest_outcome    what the recheck showed; null until it finishes. The scan it
--                     ran under ends as 'rechecked' (migration 100) and keeps no report.
--
-- Additive. Idempotent — safe to re-run.

alter table public.scan_jobs
  add column if not exists retest_check_ids text[],
  add column if not exists retest_outcome text;

alter table public.scan_jobs drop constraint if exists scan_jobs_retest_outcome_check;
alter table public.scan_jobs
  add constraint scan_jobs_retest_outcome_check check (retest_outcome is null or retest_outcome in ('still_present', 'fixed', 'not_checked'));
