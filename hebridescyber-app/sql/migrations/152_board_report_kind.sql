-- Migration 152: the monthly one-page board summary (PU-05).
--
--   scheduled_reports.kind   gains board: src/lib/pulseSummaryEmail.ts sends it.
--
-- Existing rows and access rules are unchanged.
--
-- Idempotent: safe to re-run.
alter table public.scheduled_reports drop constraint if exists scheduled_reports_kind;
alter table public.scheduled_reports add constraint scheduled_reports_kind check (kind in ('scan', 'threat_watch', 'threat_portfolio', 'board'));
