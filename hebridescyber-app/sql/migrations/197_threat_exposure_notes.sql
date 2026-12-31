-- Migration 197: notes on a threat, for one asset (Threat Watch's fix tracker).
--
-- Somewhere to say what was found while looking into it, without changing the
-- status or claiming a control is in place. Same rules as finding_comments (091):
-- the account and its team read, the acting roles write through
-- /api/threats/exposures/[id]/notes with the service role, and only its author
-- can delete one. A note that is deleted is gone; the audit log keeps that it was
-- there, not what it said.
--
-- Idempotent: safe to re-run.

create table if not exists public.threat_exposure_notes (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  exposure_id uuid not null references public.threat_exposures (id) on delete cascade,
  author uuid references auth.users (id) on delete set null,
  body text not null check (char_length(btrim(body)) between 1 and 2000),
  created_at timestamptz not null default now()
);

create index if not exists threat_exposure_notes_exposure_idx on public.threat_exposure_notes (exposure_id, created_at desc);
create index if not exists threat_exposure_notes_owner_idx on public.threat_exposure_notes (owner);

alter table public.threat_exposure_notes enable row level security;

drop policy if exists "Account and team can view threat notes" on public.threat_exposure_notes;
create policy "Account and team can view threat notes"
  on public.threat_exposure_notes for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Two-step sign-in must be complete" on public.threat_exposure_notes;
create policy "Two-step sign-in must be complete"
  on public.threat_exposure_notes as restrictive for all to authenticated
  using ((select public.session_meets_two_factor()))
  with check ((select public.session_meets_two_factor()));

-- No insert, update or delete policy: writes are service-role only.
