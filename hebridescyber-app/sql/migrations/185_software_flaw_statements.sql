-- Migration 185: "this flaw doesn't affect us", said of one flaw in one part
-- of a software parts list (src/lib/softwareFlawStatements.ts).
--
--   ecosystem, part, version  the exact part it was said of. A new version
--                             isn't covered, so the question is asked again.
--   justification             one of the five VEX reasons (vexJustifications.ts).
--   review_on                 the last day it holds. After that the flaw counts again.
--   exploited_when_set        whether CISA listed the flaw as exploited when this
--                             was said. If it is listed later, this stops holding.
--
-- It goes when its list is deleted. The owner reads their own rows, once
-- two-step sign-in is complete (116); only the server writes.
--
-- Idempotent: safe to re-run.
create table if not exists public.software_flaw_statements (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  list_id uuid not null references public.software_lists (id) on delete cascade,
  ecosystem text not null check (char_length(ecosystem) between 1 and 40),
  part text not null check (char_length(part) between 1 and 400),
  version text not null check (char_length(version) between 1 and 400),
  flaw_id text not null check (char_length(flaw_id) between 1 and 100),
  justification text not null check (justification in (
    'component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
    'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist')),
  detail text not null check (char_length(detail) between 10 and 1000),
  review_on date not null,
  exploited_when_set boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (list_id, ecosystem, part, version, flaw_id)
);

alter table public.software_flaw_statements enable row level security;

drop policy if exists "Users can view their own software flaw statements" on public.software_flaw_statements;
create policy "Users can view their own software flaw statements"
  on public.software_flaw_statements for select
  using (auth.uid() = owner);

drop policy if exists "Two-step sign-in must be complete" on public.software_flaw_statements;
create policy "Two-step sign-in must be complete"
  on public.software_flaw_statements as restrictive for all to authenticated
  using ((select public.session_meets_two_factor()))
  with check ((select public.session_meets_two_factor()));

create index if not exists software_flaw_statements_owner_idx on public.software_flaw_statements (owner);
