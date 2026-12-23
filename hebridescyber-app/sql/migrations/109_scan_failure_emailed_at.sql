-- 109: one scan-failure email per site until a scan of it finishes
-- (src/lib/scanFailureEmail.ts).
--
--   failure_emailed_at     when the owner's email about this job was accepted for
--                          sending. Not failure_notified_at (108), which is also
--                          set when no email goes out: rechecks, owners who
--                          switched scan emails off, repeats, refused sends.
--
-- Idempotent: safe to re-run.

alter table public.scan_jobs
  add column if not exists failure_emailed_at timestamptz;
