-- Migration 142: searches of the public threat list that someone asked to be
-- emailed about (src/lib/threatWatch/threatSearches.ts).
--
--   query       the filters, as they appear in the address of /threats
--   seen        what has been listed for this search already, so nothing is
--               sent twice
--   emailed_at  when this search was last in an email
--
-- Belongs to a person's own login, not to a team.
-- Service-role only. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.threat_searches (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  query text not null check (length(query) between 2 and 1000),
  seen text[] not null default '{}',
  emailed_at timestamptz,
  created_at timestamptz not null default now(),
  unique (owner, query)
);

alter table public.threat_searches enable row level security;
-- No policies on purpose: service-role only.
