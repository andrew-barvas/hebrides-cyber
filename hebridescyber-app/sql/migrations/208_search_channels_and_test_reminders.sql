-- Migration 208: where new threats for a saved search are sent
-- (src/lib/threatWatch/threatSearchChannels.ts), and which of the
-- dates agreed after a penetration test the customer was reminded of
-- (src/lib/fixDateReminders.ts).
--
--   threat_searches.send_to   email, as every search is today, or a channel the
--                             account has connected.
--   webhooks.events           may hold threat.published. No existing webhook is
--                             changed. The list is replaced whole.
--   engagement_reminders      one row a reminder sent, so none goes twice.
--                             Service-role only: RLS on, no policies.
--
-- Idempotent: safe to re-run.

alter table public.threat_searches add column if not exists send_to text not null default 'email';
alter table public.threat_searches drop constraint if exists threat_searches_send_to_check;
alter table public.threat_searches
  add constraint threat_searches_send_to_check check (send_to in ('email', 'slack', 'teams', 'webhooks'));

alter table public.webhooks drop constraint if exists webhooks_events_check;
alter table public.webhooks
  add constraint webhooks_events_check check (
    cardinality(events) between 1 and 10
    and events <@ array['scan.completed', 'scan.failed', 'findings.new', 'threat.published', 'threat.exposure.opened', 'threat.exposure.changed', 'threat.exposure.resolved', 'engagement.finding_confirmed', 'engagement.report_published', 'engagement.retest_recorded']::text[]
  );

create table if not exists public.engagement_reminders (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  -- What it was about and for which day, such as "fix:2027-01-19".
  about text not null check (about ~ '^(fix|late|risk):\d{4}-\d{2}-\d{2}$'),
  created_at timestamptz not null default now(),
  unique (engagement_id, about)
);
create index if not exists engagement_reminders_owner_idx on public.engagement_reminders (owner);
alter table public.engagement_reminders enable row level security;
