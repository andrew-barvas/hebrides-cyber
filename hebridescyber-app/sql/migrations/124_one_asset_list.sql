-- Migration 124: one asset list behind every product (docs/ASSET-REGISTER.md 6.6).
--
--   threat_assets.register_asset_id         the register asset a Threat Watch
--                                           row is about. A service has no
--                                           register entry of its own, so it
--                                           points at its website's
--   engagement_scope_hosts.asset_id         the asset a scope host was picked
--                                           from. For reference only: the host
--                                           column is the copy that was signed,
--                                           and no edit to the register can
--                                           reach it
--   asset_list_checks                       what the nightly comparison found,
--                                           one row per account, day and list.
--                                           Service role only
--
-- Nothing is dropped or renamed. Idempotent: safe to re-run.

alter table public.threat_assets add column if not exists register_asset_id uuid references public.assets (id) on delete set null;
create index if not exists threat_assets_register_idx on public.threat_assets (register_asset_id) where register_asset_id is not null;

alter table public.engagement_scope_hosts add column if not exists asset_id uuid references public.assets (id) on delete set null;
create index if not exists engagement_scope_hosts_asset_idx on public.engagement_scope_hosts (asset_id) where asset_id is not null;

update public.threat_assets t
   set register_asset_id = a.id
  from public.assets a
 where t.register_asset_id is null
   and a.owner = t.owner
   and a.kind = case when t.kind = 'service' then 'web_host' else t.kind end
   and a.asset_key = case when t.kind = 'service' then regexp_replace(t.asset_key, ':[0-9]+/[a-z]+$', '') else t.asset_key end;

create table if not exists public.asset_list_checks (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  day date not null,
  list text not null check (list in ('threat_watch', 'estate_map')),
  -- False when a list couldn't be read: that day is never a clean one.
  ok boolean not null,
  compared integer not null default 0 check (compared >= 0),
  explained integer not null default 0 check (explained >= 0),
  unexplained integer not null default 0 check (unexplained >= 0),
  detail jsonb not null default '{}'::jsonb check (octet_length(detail::text) <= 65536),
  created_at timestamptz not null default now(),
  unique (owner, day, list)
);
create index if not exists asset_list_checks_day_idx on public.asset_list_checks (day);

alter table public.asset_list_checks enable row level security;
-- No policies on purpose: service-role only.
