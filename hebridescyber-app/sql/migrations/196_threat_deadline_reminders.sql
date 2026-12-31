-- Migration 196: who has been told about a threat's fix deadline.
--
-- The deadline was already kept (due_at) and a missed one already stamped
-- (sla_breached_at), but nobody was told. src/lib/threatWatch/deadlines.ts now
-- sends one message before the date, one after it, and one before an accepted
-- risk runs out.
--
-- Each column holds the date the message was about, not when it went. So a date
-- that moves is news again, and the same date never is.
--
-- Written only by the service role. Idempotent: safe to re-run.

alter table public.threat_exposures add column if not exists due_soon_told_for timestamptz;
alter table public.threat_exposures add column if not exists overdue_told_for timestamptz;
alter table public.threat_exposures add column if not exists acceptance_told_for timestamptz;

create index if not exists threat_exposures_accepted_until_idx on public.threat_exposures (accepted_until) where status = 'risk_accepted';
