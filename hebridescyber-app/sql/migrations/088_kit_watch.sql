-- Migration 088: Kit Watch (P-01) — known-exploited and end-of-life alerts for
-- the office kit a customer runs.
--
-- The devices on CISA's Known Exploited Vulnerabilities list (VPN boxes, NAS,
-- CCTV) sit in the office, where a website scan never looks. A customer lists
-- what they run, picking each item from a catalogue (src/lib/kitWatch/
-- catalogue.ts), and we alert only when an item has a flaw on the KEV list or
-- has reached end of life.
--
--   kit_items               one declared item: its catalogue entry (or free
--                           text for "other", mapped to an entry later), model,
--                           version, and the latest check's outcome and
--                           end-of-life verdict
--   emerging_threat_alerts  (045) gains kit_item_id, so a KEV match on a kit
--                           item lands in the same ledger as a website's and
--                           is notified once. target_host is 'kit:<item id>'
--                           for those rows, keeping (owner, target_host,
--                           cve_id) unique. It also gains the patch evidence
--                           the Cyber Essentials 14-day rule asks for: when the
--                           customer installed the fix (patched_on), a note,
--                           and cleared_at when the item's version no longer
--                           matches.
--
-- Owner-readable, and read-only for the owner's team members, as
-- questionnaires (087) are. Every write goes through /api/kit-watch with the
-- service role, or the scheduled job; no insert/update/delete policy.
--
-- Idempotent — safe to re-run.

create table if not exists public.kit_items (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  -- Null for a free-text "other" item until someone maps it.
  catalogue_id text check (catalogue_id ~ '^[a-z0-9-]{1,64}$'),
  other_name text check (length(other_name) between 1 and 120),
  label text check (length(label) between 1 and 80),
  model text check (length(model) between 1 and 60),
  version text check (length(version) between 1 and 60),
  quantity integer not null default 1 check (quantity between 1 and 10000),
  notes text check (length(notes) <= 500),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  version_updated_at timestamptz,
  -- The latest check (src/lib/kitWatch/evaluate.ts).
  check_status text not null default 'pending'
    check (check_status in ('pending', 'checked', 'version_needed', 'model_unknown', 'not_checked', 'error')),
  check_note text check (length(check_note) <= 500),
  checked_at timestamptz,
  eol jsonb,
  eol_notified_at timestamptz,
  constraint kit_items_named check (catalogue_id is not null or other_name is not null)
);

create index if not exists kit_items_owner_idx on public.kit_items (owner, created_at desc);

alter table public.emerging_threat_alerts
  add column if not exists kit_item_id uuid references public.kit_items (id) on delete cascade,
  add column if not exists patched_on date,
  add column if not exists resolution_note text check (length(resolution_note) <= 500),
  add column if not exists resolved_at timestamptz,
  add column if not exists resolved_by uuid references auth.users (id) on delete set null,
  add column if not exists cleared_at timestamptz;

create index if not exists emerging_threat_alerts_kit_item_idx
  on public.emerging_threat_alerts (kit_item_id)
  where kit_item_id is not null;

alter table public.kit_items enable row level security;

drop policy if exists "Users can view their own kit items" on public.kit_items;
create policy "Users can view their own kit items"
  on public.kit_items for select
  using (owner = auth.uid());

drop policy if exists "Team members can view their team owner's kit items" on public.kit_items;
create policy "Team members can view their team owner's kit items"
  on public.kit_items for select
  using (
    owner in (
      select teams.owner_id from public.teams
      join public.team_members on team_members.team_id = teams.id
      where team_members.user_id = auth.uid()
    )
  );

-- The ledger now holds kit alerts and their patch evidence, which a team
-- member reviewing Cyber Essentials readiness needs to see too.
drop policy if exists "Team members can view their team owner's emerging threat alerts" on public.emerging_threat_alerts;
create policy "Team members can view their team owner's emerging threat alerts"
  on public.emerging_threat_alerts for select
  using (
    owner in (
      select teams.owner_id from public.teams
      join public.team_members on team_members.team_id = teams.id
      where team_members.user_id = auth.uid()
    )
  );

-- No insert/update/delete policy — writes are service-role only, through
-- /api/kit-watch and src/scripts/check-emerging-threats.ts.
