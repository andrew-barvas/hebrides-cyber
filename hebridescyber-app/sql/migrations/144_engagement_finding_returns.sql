-- Migration 144: a penetration-test finding a retest showed fixed, seen again by
-- a later scan (src/lib/testFindingWatch.ts).
--
-- Whether it is back is always worked out from finding_lifecycle. A row here
-- only records that the customer was told, so they are told once each time it
-- comes back. cleared_at is set when a later scan no longer sees it.
--
-- Service-role only, as 111 and 118. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_finding_returns (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null check (length(host) between 1 and 253),
  check_id text not null check (length(check_id) between 1 and 500),
  seen_at timestamptz not null,
  created_at timestamptz not null default now(),
  cleared_at timestamptz
);

-- One open row a finding, so two runs at once can't both tell the customer.
create unique index if not exists engagement_finding_returns_open_idx on public.engagement_finding_returns (engagement_id, host, check_id) where cleared_at is null;
create index if not exists engagement_finding_returns_owner_idx on public.engagement_finding_returns (owner);

alter table public.engagement_finding_returns enable row level security;

-- No policies on purpose: service-role only.
