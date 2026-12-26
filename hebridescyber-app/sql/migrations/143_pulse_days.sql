-- Migration 143: Pulse, one row an account a day (src/lib/pulseHistory.ts).
--
-- Counts only. A null means that part couldn't be read that day, or the account
-- doesn't use it: never a zero, which would read as "nothing wrong".
-- findings_complete is false when the finding counts were minimums.
--
-- Service-role only: read through /api/pulse. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.pulse_days (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  day date not null,
  sites_monitored integer check (sites_monitored >= 0),
  sites_checked integer check (sites_checked >= 0),
  findings_open integer check (findings_open >= 0),
  findings_critical integer check (findings_critical >= 0),
  findings_high integer check (findings_high >= 0),
  findings_known_exploited integer check (findings_known_exploited >= 0),
  findings_overdue integer check (findings_overdue >= 0),
  findings_complete boolean,
  certs_expired integer check (certs_expired >= 0),
  certs_expiring integer check (certs_expiring >= 0),
  threats_exposed integer check (threats_exposed >= 0),
  updated_at timestamptz not null default now(),
  unique (owner, day)
);

alter table public.pulse_days enable row level security;

-- No policies on purpose: service-role only.
