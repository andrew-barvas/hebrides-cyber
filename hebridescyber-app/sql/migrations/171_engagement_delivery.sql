-- Migration 171: running a penetration test well, around the testing itself
-- (docs/superpowers/specs/2026-12-28-exploit-delivery-design.md).
--
--   engagement_readiness         what the customer has sorted out before a test
--   engagement_risk_decisions    a finding the customer has decided not to fix yet
--   testers, tester_qualifications, engagement_testers
--                                who tests, what they hold, and what they're on
--   engagement_messages.about_*  which finding a message is about
--
-- Nothing here authorises or starts a test. A risk decision and a message are addressed by
-- (engagement_id, host, check_id), as in 118, because a finding gets a new id each
-- time a report is drafted. `note` and `reason` are deleted with the evidence.
--
-- Service-role only in both directions, as 106 and 118. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_readiness (
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  item text not null check (length(item) between 1 and 40),
  owner uuid not null references auth.users (id) on delete cascade,
  status text not null check (status in ('ready', 'not_needed')),
  note text not null default '' check (length(note) <= 500),
  answered_by uuid references auth.users (id) on delete set null,
  answered_at timestamptz not null default now(),
  primary key (engagement_id, item)
);
create index if not exists engagement_readiness_owner_idx on public.engagement_readiness (owner);

create table if not exists public.engagement_risk_decisions (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null check (length(host) between 1 and 253),
  check_id text not null check (length(check_id) between 1 and 500),
  reason text not null check (length(reason) <= 1000),
  accepted_by uuid references auth.users (id) on delete set null,
  accepted_by_name text not null check (length(accepted_by_name) between 1 and 200),
  accepted_by_role text not null check (length(accepted_by_role) between 1 and 200),
  review_on date not null,
  created_at timestamptz not null default now(),
  ended_at timestamptz,
  check (review_on <= (created_at at time zone 'utc')::date + 366)
);
-- One decision at a time for each finding; ended ones are the history.
create unique index if not exists engagement_risk_decisions_open_idx on public.engagement_risk_decisions (engagement_id, host, check_id) where ended_at is null;
create index if not exists engagement_risk_decisions_owner_idx on public.engagement_risk_decisions (owner);

create table if not exists public.testers (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 200),
  role text not null check (length(role) between 1 and 200),
  active boolean not null default true,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.tester_qualifications (
  id uuid primary key default gen_random_uuid(),
  tester_id uuid not null references public.testers (id) on delete cascade,
  title text not null check (length(title) between 1 and 200),
  awarded_by text not null check (length(awarded_by) between 1 and 200),
  reference text not null default '' check (length(reference) <= 200),
  expires_on date,
  -- When someone here looked at the proof. Until then no customer sees it.
  checked_on date,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists tester_qualifications_tester_idx on public.tester_qualifications (tester_id);

create table if not exists public.engagement_testers (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  tester_id uuid not null references public.testers (id) on delete cascade,
  assigned_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  removed_at timestamptz
);
create unique index if not exists engagement_testers_active_idx on public.engagement_testers (engagement_id, tester_id) where removed_at is null;
create index if not exists engagement_testers_tester_idx on public.engagement_testers (tester_id);
create index if not exists engagement_testers_owner_idx on public.engagement_testers (owner);

alter table public.engagement_messages add column if not exists about_host text check (length(about_host) between 1 and 253);
alter table public.engagement_messages add column if not exists about_check_id text check (length(about_check_id) between 1 and 500);

alter table public.engagement_readiness enable row level security;
alter table public.engagement_risk_decisions enable row level security;
alter table public.testers enable row level security;
alter table public.tester_qualifications enable row level security;
alter table public.engagement_testers enable row level security;

-- No policies on purpose: service-role only.
