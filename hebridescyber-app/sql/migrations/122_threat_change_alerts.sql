-- Migration 122: alerts when something about a threat you're exposed to changes
-- (src/lib/threatWatch/changeAlerts.ts), and the weakness types and likelihood
-- behind the filters on /threats.
--
--   threat_cves.epss_alert_base   the EPSS score last alerted on, or first seen
--   threat_changes                one row per change: a flaw's likelihood jumped,
--                                 or a source changed its fix advice
--   threat_change_alerts          who has been told, per channel, so nobody is
--                                 told twice and a failed channel is retried
--   threat_alert_routes.change_alerts   the account's switch, on by default
--   exploited_vulnerabilities.cwes      as CISA states them; null when it doesn't
--   ....epss on both feed tables        FIRST's score, for the filter
--
-- Service-role only in both directions, apart from the existing owner policy on
-- threat_alert_routes. RLS on, no policies.
--
-- Idempotent: safe to re-run.

alter table public.threat_cves add column if not exists epss_alert_base numeric check (epss_alert_base between 0 and 1);
alter table public.threat_alert_routes add column if not exists change_alerts boolean not null default true;
alter table public.exploited_vulnerabilities add column if not exists cwes text[];
alter table public.exploited_vulnerabilities add column if not exists epss numeric check (epss between 0 and 1);
alter table public.threat_advisory_facts add column if not exists epss numeric check (epss between 0 and 1);

create table if not exists public.threat_changes (
  id uuid primary key default gen_random_uuid(),
  threat_id uuid not null references public.threats (id) on delete cascade,
  cve_id text not null check (cve_id ~ '^CVE-\d{4}-\d+$'),
  kind text not null check (kind in ('likelihood', 'fix_advice')),
  -- Likelihood: the scores. Fix advice: the feed, in source.
  from_score numeric check (from_score between 0 and 1),
  to_score numeric check (to_score between 0 and 1),
  source text check (length(source) <= 40),
  -- What it changed to, so the same change is never recorded twice.
  change_key text not null check (length(change_key) <= 100),
  created_at timestamptz not null default now(),
  unique (threat_id, cve_id, kind, change_key)
);
create index if not exists threat_changes_created_idx on public.threat_changes (created_at);

create table if not exists public.threat_change_alerts (
  change_id uuid not null references public.threat_changes (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  channels_sent text[] not null default '{}',
  attempts integer not null default 0 check (attempts >= 0),
  notified_at timestamptz,
  gave_up_at timestamptz,
  created_at timestamptz not null default now(),
  primary key (change_id, owner)
);
create index if not exists threat_change_alerts_unsent_idx on public.threat_change_alerts (owner) where notified_at is null and gave_up_at is null;

alter table public.threat_changes enable row level security;
alter table public.threat_change_alerts enable row level security;
-- No policies on purpose: service-role only.
