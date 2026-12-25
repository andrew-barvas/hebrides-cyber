-- Migration 137: a customer can cancel a scan (src/lib/scanCancel.ts).
--
-- scan_jobs.cancel_requested_at is set while the job is running. The worker
-- looks at it every few seconds, stops the scan and fails the job with
-- failure_code 'cancelled'. A job that hasn't started is failed at once and
-- never needs it.
--
-- Clients read it under the table's existing policy; only the service role
-- writes. Nullable with no default, so nothing is rewritten.
--
-- Idempotent: safe to re-run.

alter table public.scan_jobs
  add column if not exists cancel_requested_at timestamptz;
