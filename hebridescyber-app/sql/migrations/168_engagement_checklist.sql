-- Migration 168: the individual tests under each area of an engagement.
--
--   engagement_checklist   one row per engagement and test an analyst has given a
--                          result: done with or without a finding, doesn't apply,
--                          or not tested. The tests themselves are in code
--                          (src/lib/engagementChecklist.ts); an area is named by
--                          the middle part of a test's id. Leaving a test out
--                          needs a reason. The customer sees counts for each area
--                          and why tests weren't done, never the note.
--
-- An engagement with no rows behaves as it did before: areas only (111).
--
-- Service-role only in both directions, as 111: admins read and write through
-- /api/admin/engagement-checklist. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_checklist (
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  test_id text not null check (test_id ~ '^(WSTG|API|CLOUD)-[A-Z]{4}-[0-9]{2}$'),
  status text not null default 'not_started' check (status in ('not_started', 'passed', 'finding', 'not_applicable', 'not_tested')),
  reason text not null default '' check (length(reason) <= 500),
  note text not null default '' check (length(note) <= 1000),
  updated_by uuid references auth.users (id) on delete set null,
  updated_at timestamptz not null default now(),
  primary key (engagement_id, test_id),
  check (status not in ('not_applicable', 'not_tested') or length(btrim(reason)) > 0)
);

alter table public.engagement_checklist enable row level security;

-- No policies on purpose: service-role only.
