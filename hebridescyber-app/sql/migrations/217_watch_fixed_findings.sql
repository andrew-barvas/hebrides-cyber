-- Migration 217: a regular scan can watch a test finding somebody wrote by hand
-- (src/lib/testFindingWatch.ts, docs/WORK-LIST.md, "After a retest").
--
--   engagement_findings.watch_check_id
--       the scanner's own check for the same weakness, chosen by our team from what
--       it has seen on that system. Null when there is none. Only used for a
--       finding with no scan check of its own (manual: and import: ids).
--
-- Service-role only, like the rest of the table (111).
--
-- Idempotent: safe to re-run.

alter table public.engagement_findings add column if not exists watch_check_id text;

alter table public.engagement_findings drop constraint if exists engagement_findings_watch_check_id_check;
alter table public.engagement_findings add constraint engagement_findings_watch_check_id_check
  check (watch_check_id is null or (length(watch_check_id) between 1 and 500 and watch_check_id !~ '^(manual|import):'));
