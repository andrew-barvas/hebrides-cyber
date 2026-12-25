-- Migration 138: when a penetration-test finding will be fixed, as agreed
-- between the customer and us (src/lib/engagementFixDates.ts).
--
-- One row a proposal, from either side. The other side agrees to it by filling
-- in agreed_at; nothing else about a row's date ever changes, so the rows are
-- the history. engagement_finding_work.due_on (118) stays what the customer's
-- own team is working to, and takes the date once it is agreed.
--
-- A finding is addressed by (engagement_id, host, check_id), as in 118, because
-- its row gets a new id each time a report is drafted.
--
-- `note` is deleted with the engagement's evidence; the dates stay.
--
-- Service-role only in both directions, as 106, 111 and 118. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_fix_dates (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null check (length(host) between 1 and 253),
  check_id text not null check (length(check_id) between 1 and 500),
  due_on date not null,
  note text not null default '' check (length(note) <= 500),
  from_team boolean not null,
  proposed_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  agreed_by uuid references auth.users (id) on delete set null,
  agreed_at timestamptz
);

create index if not exists engagement_fix_dates_engagement_idx on public.engagement_fix_dates (engagement_id, created_at);
create index if not exists engagement_fix_dates_owner_idx on public.engagement_fix_dates (owner);

alter table public.engagement_fix_dates enable row level security;

-- No policies on purpose: service-role only.
