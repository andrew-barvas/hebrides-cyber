-- Migration 177: software parts lists (SBOMs) a customer uploads, checked
-- against OSV.dev and CISA's exploited list (src/lib/softwareLists.ts).
--
--   components   [{ e, n, v }]: ecosystem, name and version. Nothing else from
--                the file is kept.
--   skipped      how many parts couldn't be checked, by reason.
--   result       the last successful check. Null until there has been one, which
--                is not the same as no known flaws.
--   check_failed_at  set when the latest check failed; the result is then older.
--   told_flaws   the exploited flaws the owner has seen on the page or been
--                alerted to, so a daily check tells them only about new ones.
--
-- The owner reads their own rows, once two-step sign-in is complete (116);
-- only the server writes.
--
-- Idempotent: safe to re-run.
create table if not exists public.software_lists (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  name text not null check (char_length(name) between 1 and 120),
  format text not null check (format in ('cyclonedx', 'spdx')),
  components jsonb not null default '[]'::jsonb,
  total_parts integer not null default 0,
  skipped jsonb not null default '{}'::jsonb,
  result jsonb,
  checked_at timestamptz,
  check_failed_at timestamptz,
  told_flaws text[] not null default '{}',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (owner, name)
);

alter table public.software_lists enable row level security;

drop policy if exists "Users can view their own software lists" on public.software_lists;
create policy "Users can view their own software lists"
  on public.software_lists for select
  using (auth.uid() = owner);

drop policy if exists "Two-step sign-in must be complete" on public.software_lists;
create policy "Two-step sign-in must be complete"
  on public.software_lists as restrictive for all to authenticated
  using ((select public.session_meets_two_factor()))
  with check ((select public.session_meets_two_factor()));

create index if not exists software_lists_due_idx on public.software_lists (checked_at nulls first);
