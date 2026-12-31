-- Migration 198: pausing a test, and restarting it (src/lib/engagementPause.ts,
-- docs/ARCHITECTURE-NOTES.md "Pausing a test").
--
-- A stop (104) ends an engagement for good and withdraws its authorisations. A
-- pause withdraws nothing and changes no date: it only holds testing until it is
-- lifted. The customer's pause and ours are kept apart, so neither side can lift
-- the other's, and testing runs only when neither is set.
--
-- Written only by the service role; the route decides who may ask. Idempotent.

alter table public.engagements add column if not exists customer_paused_at timestamptz;
alter table public.engagements add column if not exists customer_pause_reason text;
alter table public.engagements add column if not exists team_paused_at timestamptz;
alter table public.engagements add column if not exists team_pause_reason text;

alter table public.engagements drop constraint if exists engagements_pause_check;
alter table public.engagements add constraint engagements_pause_check check (
  (customer_pause_reason is null or (customer_paused_at is not null and length(customer_pause_reason) <= 500))
  and (team_pause_reason is null or (team_paused_at is not null and length(team_pause_reason) <= 500))
);

-- About the test, so the account may read it like the rest of its engagement (176).
grant select (customer_paused_at, customer_pause_reason, team_paused_at, team_pause_reason) on public.engagements to anon, authenticated;

alter table public.engagement_alerts drop constraint if exists engagement_alerts_event_check;
alter table public.engagement_alerts add constraint engagement_alerts_event_check
  check (event in ('testing_started', 'stopped', 'critical_finding', 'report_published', 'paused', 'restarted'));
