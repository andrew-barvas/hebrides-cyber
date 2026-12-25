-- Migration 134: coverage lists for APIs and cloud accounts, beside the web one.
--
--   engagements.coverage_lists
--       which lists of test areas this engagement is measured against
--       (src/lib/engagementCoverage.ts). At least one. Every engagement so far
--       was measured against the web list, so that is the default.
--
-- engagement_coverage (111) already takes any four-letter area, so its rows need
-- no change. Written only by the server, through /api/admin/engagement-progress.
--
-- Idempotent: safe to re-run.

alter table public.engagements add column if not exists coverage_lists text[] not null default '{web}';

alter table public.engagements drop constraint if exists engagements_coverage_lists_check;
alter table public.engagements add constraint engagements_coverage_lists_check
  check (cardinality(coverage_lists) > 0 and coverage_lists <@ array['web', 'api', 'cloud']);
