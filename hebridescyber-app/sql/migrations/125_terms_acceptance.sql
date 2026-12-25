-- Migration 125: which version of the Terms of Service each person accepted,
-- and when (src/lib/terms.ts).
--
--   users.terms_version       the date of the terms accepted, e.g. 2026-12-18
--   users.terms_accepted_at   when
--
-- Null means not asked yet: the dashboard asks. Written by the server only.
-- Migration 115 lets a signed-in person update full_name and company_name and
-- nothing else, so these need no grant of their own.
--
-- Idempotent: safe to re-run.

alter table public.users add column if not exists terms_version text check (length(terms_version) <= 40);
alter table public.users add column if not exists terms_accepted_at timestamptz;
