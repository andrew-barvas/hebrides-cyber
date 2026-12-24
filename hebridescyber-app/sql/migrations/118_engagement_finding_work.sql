-- Migration 118: who is fixing a penetration-test finding, by when, and in which
-- ticket (src/lib/workList.ts, docs/WORK-LIST.md).
--
-- Scan findings (078, 091) and threat exposures (092) already hold this. Only
-- findings from an engagement had nowhere to put it.
--
-- A finding is addressed by (engagement_id, host, check_id), not by a row id: it
-- starts in engagement_findings, moves to engagement_report_items when the
-- report is drafted, and gets new ids whenever a draft is made again.
--
-- The ticket is kept here and not in ticket_links on purpose. The scanner closes
-- tickets there when a scan stops seeing something, but only a retest can say
-- that one of these is fixed.
--
-- `status` is what the person fixing it says. There is no "confirmed fixed" to
-- store: that comes from engagement_report_items.retest_status.
--
-- Service-role only in both directions, as 106, 111 and 112. RLS on, no policies.
--
-- Idempotent — safe to re-run.

create table if not exists public.engagement_finding_work (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null check (length(host) between 1 and 253),
  check_id text not null check (length(check_id) between 1 and 500),
  assignee uuid references auth.users (id) on delete set null,
  due_on date,
  status text not null default 'open' check (status in ('open', 'in_progress', 'fixed')),
  status_at timestamptz not null default now(),
  issue_key text check (length(issue_key) <= 200),
  issue_url text check (length(issue_url) <= 2000),
  updated_by uuid references auth.users (id) on delete set null,
  updated_at timestamptz not null default now(),
  unique (engagement_id, host, check_id)
);

create index if not exists engagement_finding_work_owner_idx on public.engagement_finding_work (owner);

alter table public.engagement_finding_work enable row level security;

-- No policies on purpose: service-role only.
