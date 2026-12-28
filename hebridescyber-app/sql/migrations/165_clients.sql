-- Migration 165: an agency's own list of clients, and which of its sites are
-- whose (src/lib/clients.ts).
--
--   clients       a name the agency chose. It is a label: it gives nobody
--                 access to anything, and holds no contact details.
--   client_sites  one client a site, by host name, as scans and findings are
--                 matched. A site with no row belongs to no client, which is
--                 how every account starts.
--
-- Service-role only: read and changed through /api/clients. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.clients (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  name text not null check (length(name) between 1 and 80 and name = btrim(name)),
  archived_at timestamptz,
  created_at timestamptz not null default now(),
  unique (id, owner)
);

create unique index if not exists clients_owner_name_idx on public.clients (owner, lower(name));

create table if not exists public.client_sites (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null check (length(host) between 1 and 253 and host = lower(host)),
  client_id uuid not null,
  created_at timestamptz not null default now(),
  unique (owner, host),
  -- Both columns, so a site can never point at another account's client.
  foreign key (client_id, owner) references public.clients (id, owner) on delete cascade
);

create index if not exists client_sites_client_idx on public.client_sites (client_id);

alter table public.clients enable row level security;
alter table public.client_sites enable row level security;
-- No policies on purpose: service-role only.
