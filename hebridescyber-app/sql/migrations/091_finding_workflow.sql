-- Migration 091: finding workflow statuses and comments
-- (docs/FINDING-WORKFLOW.md).
--
-- Three changes, all keyed on (owner, target_host, check_id) — the identity
-- finding_lifecycle (043), finding_triage (046) and finding_assignments (078)
-- already share, so a status or a comment holds across scans of that site.
--
-- 1. finding_triage gains a fourth state, not_applicable: the finding is real
--    but does not apply here (closed without a fix, with a reason). It
--    behaves like accepted_risk everywhere: out of the open list, SLA
--    tracking and the CI gate, still counted in the score.
--
-- 2. finding_work_status: where the fix stands for a finding that is still
--    open — in_progress, mitigated or awaiting_validation. One row per
--    finding at most; no row means "open". The scanner never writes it:
--    a scan that no longer sees the finding resolves it in finding_lifecycle,
--    which wins over any row here, and the row is kept so a finding that
--    reappears comes back with the status it had (src/lib/findingStatus.ts).
--    Service-role only in both directions, like finding_assignments: reads go
--    through GET /api/findings and /api/findings/board.
--
-- 3. finding_comments: plain-text notes on a finding, by the account's own
--    users. Readable by the owner and their team members (RLS below, the
--    kit_items pattern from 088); written and deleted only through
--    /api/findings/comments with the service role, which lets only the
--    author delete a comment. Every write is audited.
--
-- Idempotent — safe to re-run.

-- 1. not_applicable on finding_triage -----------------------------------------

alter table public.finding_triage drop constraint if exists finding_triage_state_check;
alter table public.finding_triage
  add constraint finding_triage_state_check
  check (state in ('accepted_risk', 'false_positive', 'snoozed', 'not_applicable'));

-- 2. finding_work_status --------------------------------------------------------

create table if not exists public.finding_work_status (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  target_host text not null,
  check_id text not null,
  status text not null check (status in ('in_progress', 'mitigated', 'awaiting_validation')),
  set_by uuid references auth.users (id) on delete set null,
  set_at timestamptz not null default now(),
  unique (owner, target_host, check_id)
);

create index if not exists finding_work_status_owner_idx on public.finding_work_status (owner);

alter table public.finding_work_status enable row level security;

-- No policies on purpose: service-role only.

-- 3. finding_comments -----------------------------------------------------------

create table if not exists public.finding_comments (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  target_host text not null,
  check_id text not null,
  author uuid references auth.users (id) on delete set null,
  body text not null check (char_length(btrim(body)) between 1 and 2000),
  created_at timestamptz not null default now()
);

create index if not exists finding_comments_finding_idx
  on public.finding_comments (owner, target_host, check_id, created_at);

alter table public.finding_comments enable row level security;

drop policy if exists "Users can view comments on their own findings" on public.finding_comments;
create policy "Users can view comments on their own findings"
  on public.finding_comments for select
  using (auth.uid() = owner);

drop policy if exists "Team members can view comments on their team owner's findings" on public.finding_comments;
create policy "Team members can view comments on their team owner's findings"
  on public.finding_comments for select
  using (
    owner in (
      select teams.owner_id from public.teams
      join public.team_members on team_members.team_id = teams.id
      where team_members.user_id = auth.uid()
    )
  );

-- No insert/update/delete policy — writes are service-role only, through
-- /api/findings/comments.
