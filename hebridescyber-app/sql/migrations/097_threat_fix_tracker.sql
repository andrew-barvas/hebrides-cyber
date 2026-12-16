-- Migration 097: Threat Watch fix tracker (E-80 phase 5,
-- docs/THREAT-WATCH.md §3.4, §3.5, §4.4, §5.5, §6.3).
--
--   threat_risk_acceptances    one row per request to accept a risk: who asked
--                              and why, who decided, and until when. Two
--                              people, or a sole user's typed self-approval,
--                              recorded as such. At most one undecided request
--                              per exposure. Rows are kept after the
--                              acceptance ends: they are the evidence.
--   threat_checklist_progress  which "after you patch" steps were ticked, by
--                              whom and when. The step's wording is kept with
--                              the tick, so a tick never carries over to a
--                              step that was later reworded.
--   threat_rechecks            "Check it's fixed" requests for one asset and
--                              the scan job that runs them. At most one open
--                              recheck per asset. outcome 'couldnt_check' is a
--                              failed or incomplete check, never a fix.
--
-- scan_job_id has no foreign key on purpose: the recheck row is written before
-- its job, so the worker can never claim a job whose recheck it can't see.
--
-- RLS (§6.4): SELECT where caller_can_view_owner(owner) (migration 092). No
-- client write policy: every write goes through an API route or a job with the
-- service role.
--
-- Idempotent — safe to re-run.

create table if not exists public.threat_risk_acceptances (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  exposure_id uuid not null references public.threat_exposures (id) on delete cascade,
  requester uuid references auth.users (id) on delete set null,
  reason text not null check (length(reason) between 10 and 1000),
  requested_at timestamptz not null default now(),
  -- The end date asked for; what is approved can't be later.
  requested_until timestamptz not null,
  -- superseded: the exposure closed or moved on before anyone decided.
  decision text check (decision in ('approved', 'rejected', 'superseded')),
  approver uuid references auth.users (id) on delete set null,
  decided_at timestamptz,
  decision_note text check (length(decision_note) <= 1000),
  self_approved boolean not null default false,
  expires_at timestamptz,
  -- Stamped when the job reopens the exposure.
  expired_at timestamptz,
  constraint threat_risk_decided_fields check ((decision is null) = (decided_at is null)),
  constraint threat_risk_approved_expires check (decision is distinct from 'approved' or expires_at is not null),
  -- 90 days at most (transitions.ts MAX_ACCEPTANCE_DAYS); a day's slack for clocks.
  constraint threat_risk_max_length check (expires_at is null or expires_at <= decided_at + interval '91 days')
);

create unique index if not exists threat_risk_one_pending_idx on public.threat_risk_acceptances (exposure_id) where decision is null;
create index if not exists threat_risk_exposure_idx on public.threat_risk_acceptances (exposure_id, requested_at desc);
create index if not exists threat_risk_owner_idx on public.threat_risk_acceptances (owner, requested_at desc);

create table if not exists public.threat_checklist_progress (
  owner uuid not null references auth.users (id) on delete cascade,
  exposure_id uuid not null references public.threat_exposures (id) on delete cascade,
  item_position integer not null check (item_position between 0 and 99),
  item_text text not null check (length(item_text) between 1 and 1000),
  completed_by uuid references auth.users (id) on delete set null,
  completed_at timestamptz not null default now(),
  primary key (exposure_id, item_position)
);

create index if not exists threat_checklist_owner_idx on public.threat_checklist_progress (owner);

create table if not exists public.threat_rechecks (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  exposure_id uuid not null references public.threat_exposures (id) on delete cascade,
  asset_id uuid not null references public.threat_assets (id) on delete cascade,
  requested_by uuid references auth.users (id) on delete set null,
  requested_at timestamptz not null default now(),
  -- Allowlist keys from src/lib/threatWatch/safeChecks.ts; the worker filters them again.
  checks text[] not null check (cardinality(checks) between 1 and 20),
  scan_job_id uuid not null unique,
  scan_id uuid references public.scans (id) on delete set null,
  status text not null default 'queued' check (status in ('queued', 'settled')),
  outcome text check (outcome in ('fixed', 'still_affected', 'not_seen', 'couldnt_check')),
  note text check (length(note) <= 500),
  settled_at timestamptz,
  constraint threat_rechecks_settled_fields check ((status = 'settled') = (outcome is not null and settled_at is not null))
);

create unique index if not exists threat_rechecks_one_open_idx on public.threat_rechecks (asset_id) where status = 'queued';
create index if not exists threat_rechecks_exposure_idx on public.threat_rechecks (exposure_id, requested_at desc);
create index if not exists threat_rechecks_owner_idx on public.threat_rechecks (owner, requested_at desc);

-- What the expiry and deadline sweeps read.
create index if not exists threat_exposures_accepted_until_idx on public.threat_exposures (accepted_until) where status = 'risk_accepted';
create index if not exists threat_exposures_sla_idx on public.threat_exposures (due_at) where sla_breached_at is null;

-- ---------------------------------------------------------------------------
-- RLS: the account and its team can read (§6.4)
-- ---------------------------------------------------------------------------
alter table public.threat_risk_acceptances enable row level security;
alter table public.threat_checklist_progress enable row level security;
alter table public.threat_rechecks enable row level security;

drop policy if exists "Account and team can view threat risk acceptances" on public.threat_risk_acceptances;
create policy "Account and team can view threat risk acceptances"
  on public.threat_risk_acceptances for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Account and team can view threat checklist progress" on public.threat_checklist_progress;
create policy "Account and team can view threat checklist progress"
  on public.threat_checklist_progress for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Account and team can view threat rechecks" on public.threat_rechecks;
create policy "Account and team can view threat rechecks"
  on public.threat_rechecks for select to authenticated
  using (public.caller_can_view_owner(owner));
