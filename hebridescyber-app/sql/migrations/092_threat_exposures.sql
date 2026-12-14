-- Migration 092: Threat Watch exposure records (E-80 phase 2,
-- docs/THREAT-WATCH.md §4.2, §4.3, §6.4).
--
-- The exposure engine (src/lib/threatWatch/engine.ts, run by
-- src/scripts/run-threat-watch.ts) answers "am I affected?" for every
-- published threat against every asset an account has, with evidence.
--
--   threat_assets            a stable key for anything we can assess: a
--                            website host, a service on a host, a device
--                            running the agent, or a Kit Watch item. facts
--                            holds the compact observations the engine last
--                            evaluated (so the curator's dry run can evaluate
--                            a draft without re-reading every scan)
--   threat_exposures         one row per (owner, threat, asset): the verdict
--                            (what the evidence says now, set only by the
--                            engine), the status (where the fix stands), the
--                            evidence and its hash, and the timers phase 5 uses
--   threat_exposure_events   append-only history: verdict and status changes,
--                            failed checks, alerts
--   threat_owner_summaries   per-owner, per-threat counts kept by the job, so
--                            the board never counts on request
--
-- caller_can_view_owner(owner): the one tenancy helper every Threat Watch
-- policy uses (§6.1): the account itself or a member of its team. SECURITY
-- DEFINER with a pinned search_path, so a policy never reads team_members
-- inline (rule 25).
--
-- RLS: SELECT where caller_can_view_owner(owner); no client write policy.
-- Every write goes through the job or an API route with the service role.
--
-- Idempotent — safe to re-run.

create or replace function public.caller_can_view_owner(p_owner uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select p_owner is not null and auth.uid() is not null and (
    p_owner = auth.uid()
    or exists (
      select 1 from public.teams t
      join public.team_members m on m.team_id = t.id
      where t.owner_id = p_owner and m.user_id = auth.uid()
    )
  );
$$;

revoke all on function public.caller_can_view_owner(uuid) from public;
grant execute on function public.caller_can_view_owner(uuid) to authenticated, service_role;

create table if not exists public.threat_assets (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  kind text not null check (kind in ('web_host', 'service', 'device', 'kit_item')),
  asset_key text not null check (length(asset_key) between 1 and 300),
  label text not null check (length(label) between 1 and 200),
  -- The compact observations last evaluated (src/lib/threatWatch/assets.ts),
  -- capped well under the exposure evidence limit.
  facts jsonb not null default '{}'::jsonb check (octet_length(facts::text) <= 65536),
  facts_hash text not null default '',
  -- When a working source last saw this asset.
  last_seen_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (owner, kind, asset_key)
);

create table if not exists public.threat_exposures (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  threat_id uuid not null references public.threats (id) on delete cascade,
  asset_id uuid not null references public.threat_assets (id) on delete cascade,
  verdict text not null check (verdict in ('exposed', 'possibly_exposed', 'not_seen', 'error')),
  confidence text not null check (confidence in ('high', 'medium', 'low')),
  reason text not null check (reason ~ '^[a-z_]{2,40}$'),
  evidence jsonb not null default '{}'::jsonb check (octet_length(evidence::text) <= 32768),
  evidence_hash text not null,
  catalogue_version integer not null check (catalogue_version >= 1),
  -- Where the fix stands (§4.3). Null while the asset has never been Exposed
  -- or Possibly exposed: there is nothing to fix.
  status text check (status in ('open', 'in_progress', 'patched_unverified', 'verified_fixed', 'no_longer_seen', 'risk_requested', 'risk_accepted')),
  -- The last check that failed while an earlier verdict was kept (rule 7):
  -- { reason, note, at }. Null once a check works again.
  check_error jsonb check (check_error is null or octet_length(check_error::text) <= 2048),
  assignee uuid references auth.users (id) on delete set null,
  first_seen_at timestamptz not null default now(),
  last_checked_at timestamptz not null default now(),
  last_changed_at timestamptz not null default now(),
  first_alerted_at timestamptz,
  patched_at timestamptz,
  verified_at timestamptz,
  due_at timestamptz,
  sla_breached_at timestamptz,
  accepted_until timestamptz,
  unique (owner, threat_id, asset_id)
);

-- §11's indexes. The board reads summaries; the detail page pages through
-- one threat's rows for one owner, newest change first.
create index if not exists threat_exposures_owner_verdict_idx on public.threat_exposures (owner, threat_id, verdict);
create index if not exists threat_exposures_owner_page_idx on public.threat_exposures (owner, threat_id, last_changed_at desc, id desc);
create index if not exists threat_exposures_open_due_idx on public.threat_exposures (owner, status, due_at) where status = 'open';
create index if not exists threat_exposures_threat_idx on public.threat_exposures (threat_id);
create index if not exists threat_exposures_asset_idx on public.threat_exposures (asset_id);

create table if not exists public.threat_exposure_events (
  id bigint generated always as identity primary key,
  exposure_id uuid not null references public.threat_exposures (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  at timestamptz not null default now(),
  kind text not null check (kind ~ '^[a-z_]{2,40}$'),
  from_value text check (length(from_value) <= 60),
  to_value text check (length(to_value) <= 60),
  -- Null for the system (the engine).
  actor uuid references auth.users (id) on delete set null,
  detail jsonb not null default '{}'::jsonb check (octet_length(detail::text) <= 8192)
);

create index if not exists threat_exposure_events_exposure_idx on public.threat_exposure_events (exposure_id, at desc);
create index if not exists threat_exposure_events_owner_idx on public.threat_exposure_events (owner, at desc);

-- History is append-only: an event, once written, never changes.
create or replace function public.threat_exposure_events_append_only()
returns trigger
language plpgsql
as $$
begin
  raise exception 'threat_exposure_events rows are append-only';
end;
$$;

drop trigger if exists threat_exposure_events_no_update on public.threat_exposure_events;
create trigger threat_exposure_events_no_update
  before update on public.threat_exposure_events
  for each row execute function public.threat_exposure_events_append_only();

create table if not exists public.threat_owner_summaries (
  owner uuid not null references auth.users (id) on delete cascade,
  threat_id uuid not null references public.threats (id) on delete cascade,
  exposed integer not null default 0 check (exposed >= 0),
  possibly integer not null default 0 check (possibly >= 0),
  not_seen integer not null default 0 check (not_seen >= 0),
  error integer not null default 0 check (error >= 0),
  fixed integer not null default 0 check (fixed >= 0),
  -- Exposed or Possibly exposed records whose last check failed (the verdict
  -- shown is the last good one).
  check_failed integer not null default 0 check (check_failed >= 0),
  catalogue_version integer not null default 1,
  updated_at timestamptz not null default now(),
  primary key (owner, threat_id)
);

alter table public.threat_assets enable row level security;
alter table public.threat_exposures enable row level security;
alter table public.threat_exposure_events enable row level security;
alter table public.threat_owner_summaries enable row level security;

drop policy if exists "Account and team can view threat assets" on public.threat_assets;
create policy "Account and team can view threat assets"
  on public.threat_assets for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Account and team can view threat exposures" on public.threat_exposures;
create policy "Account and team can view threat exposures"
  on public.threat_exposures for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Account and team can view threat exposure events" on public.threat_exposure_events;
create policy "Account and team can view threat exposure events"
  on public.threat_exposure_events for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Account and team can view threat summaries" on public.threat_owner_summaries;
create policy "Account and team can view threat summaries"
  on public.threat_owner_summaries for select to authenticated
  using (public.caller_can_view_owner(owner));

-- No insert/update/delete policy: writes go through
-- src/scripts/run-threat-watch.ts and API routes with the service role.
