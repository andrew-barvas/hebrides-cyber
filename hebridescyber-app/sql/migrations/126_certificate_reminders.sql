-- Migration 126: certificate reminders already sent.
--
--   certificate_reminders
--       one row per site, certificate end date and stage (30, 14, 7 or 1 days
--       left), so each reminder goes out once (src/lib/certificateReminders.ts).
--       A renewed certificate has a new end date, and starts again.
--
-- Service-role only. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.certificate_reminders (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null,
  valid_to timestamptz not null,
  stage integer not null check (stage in (1, 7, 14, 30)),
  created_at timestamptz not null default now(),
  unique (owner, host, valid_to, stage)
);

alter table public.certificate_reminders enable row level security;
-- No policies on purpose: service-role only.
