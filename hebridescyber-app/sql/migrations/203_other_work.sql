-- Migration 203: who is dealing with a software part that has known flaws, or a
-- lookalike domain, by when, and in which ticket (src/lib/otherWork.ts,
-- docs/WORK-LIST.md).
--
-- Scan findings (078, 091), threat exposures (092) and penetration-test findings
-- (118) already hold this. These two kinds had nowhere to put it.
--
--   kind     software or lookalike
--   subject  which one: the list, registry, name and version of a part, or the
--            lookalike domain. Not a link to a row: a part has no row of its own.
--   status   what the person fixing a software part says. A lookalike's standing
--            stays in lookalike_domains.case_status (180) and is never copied here.
--
-- Service-role only in both directions, as 118. RLS on, no policies.
--
-- Idempotent: safe to re-run.
create table if not exists public.other_work (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  kind text not null check (kind in ('software', 'lookalike')),
  subject text not null check (char_length(subject) between 1 and 1000),
  assignee uuid references auth.users (id) on delete set null,
  due_on date,
  status text not null default 'open' check (status in ('open', 'in_progress', 'fixed')),
  status_at timestamptz not null default now(),
  issue_key text check (char_length(issue_key) <= 200),
  issue_url text check (char_length(issue_url) <= 2000),
  updated_by uuid references auth.users (id) on delete set null,
  updated_at timestamptz not null default now(),
  unique (owner, kind, subject)
);

alter table public.other_work enable row level security;

-- No policies on purpose: service-role only.
