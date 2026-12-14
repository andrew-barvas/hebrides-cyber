-- Migration 094: the asset register, phase 1 (docs/ASSET-REGISTER.md §5.1, E-82).
--
-- One list of everything an account owns that we can see or that the
-- customer told us about. A thin register over the existing sources, never a
-- copy or a replacement of them (OT-84 Q1, decided 2026-12-14):
--
--   assets           one row per asset, unique on (owner, kind, asset_key),
--                    with the context a person adds: responsible person,
--                    criticality, environment, internet-facing, status, notes
--   asset_sources    which source rows saw it (monitored_targets,
--                    asset_inventory, agent_devices, kit_items), and when a
--                    source row went away. source_id is text, not a foreign
--                    key, because it points at four tables (as ticket_links,
--                    016, does with check_id)
--   asset_events     the customer-visible history for the detail page
--   asset_sync_runs  the reconcile job's watermarks and failures (service
--                    role only)
--
-- The register is the source of truth for criticality and environment. The
-- 067 columns on monitored_targets stay, and the API mirrors every edit onto
-- them, until no reader uses them; they are never dropped here (rule 24).
--
-- RLS: SELECT through caller_can_view_owner() (migration 092, Threat Watch
-- phase 2: the account itself or a member of its team). Device assets are the
-- account owner's alone (§10.3), and the child tables follow their asset
-- through caller_can_view_asset(), SECURITY DEFINER, so no policy sub-selects
-- assets inline (rule 25). No client write policy: every write goes through
-- an API route or the reconcile job with the service role, after the role
-- checks in src/lib/assetRegister/access.ts.
--
-- Creates tables only; the reconcile job back-fills per owner in batches, so
-- this stays fast. Idempotent — safe to re-run.

create table if not exists public.assets (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  kind text not null check (kind in ('web_host', 'service', 'device', 'kit_item')),
  asset_key text not null check (length(asset_key) between 1 and 300),
  -- Services only (phase 3): the web host they run on.
  parent_asset_id uuid references public.assets (id) on delete cascade,
  label text not null check (length(label) between 1 and 200),
  display_name text check (length(display_name) between 1 and 80),
  criticality text not null default 'normal' check (criticality in ('low', 'normal', 'high')),
  -- For the "criticality" sort's index and cursor: high first.
  criticality_rank smallint generated always as (case criticality when 'high' then 2 when 'normal' then 1 else 0 end) stored,
  environment text check (environment in ('production', 'staging', 'development', 'test')),
  internet_facing_derived boolean check (internet_facing_derived is null or internet_facing_derived),
  internet_facing_derived_at timestamptz,
  internet_facing_manual boolean,
  internet_facing_note text check (length(internet_facing_note) <= 200),
  status text not null default 'active' check (status in ('active', 'retired', 'unknown')),
  status_reason text check (status_reason in ('seen', 'not_seen_recently', 'source_removed', 'never_observed')),
  status_changed_at timestamptz not null default now(),
  retired_at timestamptz,
  retired_by uuid references auth.users (id) on delete set null,
  reappeared_at timestamptz,
  responsible_user uuid references auth.users (id) on delete set null,
  responsible_name text check (length(responsible_name) between 1 and 80),
  notes text check (length(notes) <= 1000),
  first_seen_at timestamptz,
  last_seen_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- When a person last set criticality or environment. Null means the
  -- context is still the back-fill's, so Fix First keeps its old ranks.
  context_updated_at timestamptz,
  context_updated_by uuid references auth.users (id) on delete set null,
  unique (owner, kind, asset_key),
  constraint assets_one_responsible check (responsible_user is null or responsible_name is null),
  constraint assets_parent_only_for_services check (parent_asset_id is null or kind = 'service')
);

create index if not exists assets_list_idx on public.assets (owner, status, kind, label, id);
create index if not exists assets_owner_label_idx on public.assets (owner, label, id);
create index if not exists assets_owner_criticality_idx on public.assets (owner, criticality_rank desc, label, id);
create index if not exists assets_owner_last_seen_idx on public.assets (owner, last_seen_at desc nulls last, id);
create index if not exists assets_owner_responsible_idx on public.assets (owner, responsible_user) where responsible_user is not null;
create index if not exists assets_context_idx on public.assets (owner, kind) where context_updated_at is not null;
create index if not exists assets_parent_idx on public.assets (parent_asset_id) where parent_asset_id is not null;

create table if not exists public.asset_sources (
  id uuid primary key default gen_random_uuid(),
  asset_id uuid not null references public.assets (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  source text not null check (source in ('monitored_target', 'scan_inventory', 'easm', 'scan_finding', 'agent_device', 'kit_item')),
  source_id text not null check (length(source_id) between 1 and 300),
  discovered_via text check (length(discovered_via) between 1 and 40),
  first_linked_at timestamptz not null default now(),
  last_seen_at timestamptz,
  removed_at timestamptz,
  removed_reason text check (removed_reason in ('deleted', 'revoked', 'not_seen')),
  unique (asset_id, source, source_id),
  constraint asset_sources_removed_reason check ((removed_at is null) = (removed_reason is null))
);

create index if not exists asset_sources_lookup_idx on public.asset_sources (owner, source, source_id);
create index if not exists asset_sources_asset_idx on public.asset_sources (asset_id);

create table if not exists public.asset_events (
  id bigint generated always as identity primary key,
  asset_id uuid not null references public.assets (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  at timestamptz not null default now(),
  kind text not null check (kind in (
    'first_seen', 'source_linked', 'source_removed', 'status_changed', 'context_changed',
    'tagged', 'untagged', 'relation_changed', 'reappeared'
  )),
  from_value text check (length(from_value) <= 200),
  to_value text check (length(to_value) <= 200),
  -- Null for the system (the sync); a person's edit names them.
  actor uuid references auth.users (id) on delete set null,
  detail jsonb check (detail is null or octet_length(detail::text) <= 4096)
);

create index if not exists asset_events_asset_idx on public.asset_events (asset_id, at desc);
create index if not exists asset_events_retention_idx on public.asset_events (at);

create table if not exists public.asset_sync_runs (
  owner uuid not null references auth.users (id) on delete cascade,
  source text not null check (source in ('monitored_target', 'scan_inventory', 'easm', 'scan_finding', 'agent_device', 'kit_item')),
  last_ok_at timestamptz,
  last_error_at timestamptz,
  error_count integer not null default 0 check (error_count >= 0),
  primary key (owner, source)
);

-- Device assets are the account owner's alone; everything else follows the team (§10.3).
create or replace function public.caller_can_view_asset(p_asset_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.assets a
    where a.id = p_asset_id
      and public.caller_can_view_owner(a.owner)
      and (a.kind <> 'device' or a.owner = auth.uid())
  );
$$;

revoke all on function public.caller_can_view_asset(uuid) from public;
grant execute on function public.caller_can_view_asset(uuid) to authenticated, service_role;

alter table public.assets enable row level security;
alter table public.asset_sources enable row level security;
alter table public.asset_events enable row level security;
alter table public.asset_sync_runs enable row level security;

drop policy if exists "Account and team can view assets" on public.assets;
create policy "Account and team can view assets"
  on public.assets for select to authenticated
  using (public.caller_can_view_owner(owner) and (kind <> 'device' or owner = auth.uid()));

drop policy if exists "Account and team can view asset sources" on public.asset_sources;
create policy "Account and team can view asset sources"
  on public.asset_sources for select to authenticated
  using (public.caller_can_view_owner(owner) and public.caller_can_view_asset(asset_id));

drop policy if exists "Account and team can view asset events" on public.asset_events;
create policy "Account and team can view asset events"
  on public.asset_events for select to authenticated
  using (public.caller_can_view_owner(owner) and public.caller_can_view_asset(asset_id));

-- asset_sync_runs: no policy, so only the service role reads or writes it.
