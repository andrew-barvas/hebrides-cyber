-- Migration 129: Slack and Microsoft Teams alerts that didn't get through
-- (src/lib/chatAlertHealth.ts). One row per channel that is failing now. The
-- next message that is accepted deletes it, and so does saving a new link.
--
-- Service-role only: RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.chat_alert_failures (
  owner uuid not null references auth.users (id) on delete cascade,
  channel text not null check (channel in ('slack', 'teams')),
  last_failed_at timestamptz not null default now(),
  -- When the owner was emailed, so one broken link means one email.
  emailed_at timestamptz,
  primary key (owner, channel)
);

alter table public.chat_alert_failures enable row level security;
-- No policies on purpose: service-role only.
