-- Migration 098: KEV-speed rechecks and out-of-band alerts (E-79).
--
-- When CISA adds a CVE to its Known Exploited Vulnerabilities catalog and a
-- customer's last scan showed an affected product or version (website
-- technology or a network service's banner version), the 6-hourly emerging-
-- threat job (src/scripts/check-emerging-threats.ts) no longer alerts on that
-- old evidence. It queues a same-day recheck of the host instead: a passive,
-- version-and-banner-only scan job inside the customer's verified scope. The
-- worker re-matches the fresh result; only a host that is still affected (or
-- one we could not recheck: "couldn't check" is never "clean") is alerted, by
-- email, Slack/Teams and the dashboard. Logic: src/lib/kevRecheck/.
--
--   exposure_rechecks       one same-day recheck of one host, tied 1:1 to the
--                           scan_jobs row that runs it. Generic on purpose:
--                           reason 'kev' is E-79; 'threat_check' is allowed
--                           but unused ("Check it's fixed" has its own
--                           threat_rechecks table, 097). At most one open
--                           (queued) recheck per host and reason, so two
--                           overlapping runs can't queue it twice.
--   emerging_threat_alerts  (045) gains the recheck link and verdict, and the
--                           matched technology and version ranges, so the
--                           worker can re-match without another NVD lookup.
--   kev_alerts              the out-of-band alert ledger: exactly one row per
--                           (account, CVE). A sender claims the row with a
--                           conditional update (claimed_at is null) before it
--                           sends, so two workers finishing rechecks for the
--                           same CVE at once can't both send; notified_at is
--                           stamped only after a channel delivered.
--
-- RLS: owners, and their team members, read their own rows; there is no
-- client write policy anywhere: every write is the scheduled job or the scan
-- worker, with the service role.
--
-- Idempotent — safe to re-run.

create table if not exists public.exposure_rechecks (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  target_url text not null check (target_url ~ '^https?://' and length(target_url) <= 2000),
  target_host text not null check (length(target_host) between 1 and 253),
  reason text not null check (reason in ('kev', 'threat_check')),
  status text not null default 'queued' check (status in ('queued', 'completed', 'failed')),
  scan_job_id uuid unique references public.scan_jobs (id) on delete set null,
  scan_id uuid references public.scans (id) on delete set null,
  note text check (length(note) <= 500),
  requested_at timestamptz not null default now(),
  completed_at timestamptz
);

create unique index if not exists exposure_rechecks_one_open_idx
  on public.exposure_rechecks (owner, target_host, reason)
  where status = 'queued';

create index if not exists exposure_rechecks_queued_idx
  on public.exposure_rechecks (requested_at)
  where status = 'queued';

alter table public.emerging_threat_alerts
  add column if not exists recheck_id uuid references public.exposure_rechecks (id) on delete set null,
  add column if not exists recheck_status text check (recheck_status in ('queued', 'confirmed', 'cleared', 'unverified')),
  add column if not exists rechecked_at timestamptz,
  add column if not exists match_tech text check (length(match_tech) <= 300),
  add column if not exists match_reason text check (match_reason in ('version_in_range', 'version_unknown', 'partial_version', 'distro_packaged', 'platform_specific')),
  add column if not exists match_ranges jsonb;

create index if not exists emerging_threat_alerts_recheck_idx
  on public.emerging_threat_alerts (recheck_id)
  where recheck_id is not null;

create table if not exists public.kev_alerts (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  cve_id text not null check (cve_id ~ '^CVE-[0-9]{4}-[0-9]+$'),
  hosts text[] not null default '{}',
  -- CISA's catalog entry, kept so the worker can write the alert without
  -- re-reading the KEV feed.
  vulnerability_name text check (length(vulnerability_name) <= 300),
  kev_date_added date,
  ransomware boolean,
  claimed_at timestamptz,
  notified_at timestamptz,
  created_at timestamptz not null default now(),
  unique (owner, cve_id)
);

create index if not exists kev_alerts_unsent_idx
  on public.kev_alerts (created_at)
  where notified_at is null;

alter table public.exposure_rechecks enable row level security;
alter table public.kev_alerts enable row level security;

drop policy if exists "Users can view their own exposure rechecks" on public.exposure_rechecks;
create policy "Users can view their own exposure rechecks"
  on public.exposure_rechecks for select
  using (owner = auth.uid());

drop policy if exists "Team members can view their team owner's exposure rechecks" on public.exposure_rechecks;
create policy "Team members can view their team owner's exposure rechecks"
  on public.exposure_rechecks for select
  using (
    owner in (
      select teams.owner_id from public.teams
      join public.team_members on team_members.team_id = teams.id
      where team_members.user_id = auth.uid()
    )
  );

drop policy if exists "Users can view their own KEV alerts" on public.kev_alerts;
create policy "Users can view their own KEV alerts"
  on public.kev_alerts for select
  using (owner = auth.uid());

drop policy if exists "Team members can view their team owner's KEV alerts" on public.kev_alerts;
create policy "Team members can view their team owner's KEV alerts"
  on public.kev_alerts for select
  using (
    owner in (
      select teams.owner_id from public.teams
      join public.team_members on team_members.team_id = teams.id
      where team_members.user_id = auth.uid()
    )
  );

-- No insert/update/delete policy — writes are service-role only, through
-- src/lib/kevRecheck/ (the 6-hourly job and the scan worker).
