-- Migration 180: what the owner did about each lookalike domain
-- (src/lib/lookalikeCases.ts).
--
--   lookalike_domains.case_status      where it stands. Everything already found starts as new.
--   lookalike_domains.reported_to      who it was reported to.
--   lookalike_domains.reported_at      when that was first recorded.
--   lookalike_domains.case_note        the owner's own note.
--   lookalike_domains.case_updated_at  when any of these last changed.
--   lookalike_domains.reopened_at      when a new certificate appeared after the owner marked it taken down.
--
-- Access rules are unchanged: the owner reads their own rows and only the
-- server writes them.
--
-- Idempotent: safe to re-run.
alter table public.lookalike_domains add column if not exists case_status text not null default 'new';
alter table public.lookalike_domains add column if not exists reported_to text[] not null default '{}';
alter table public.lookalike_domains add column if not exists reported_at timestamptz;
alter table public.lookalike_domains add column if not exists case_note text not null default '';
alter table public.lookalike_domains add column if not exists case_updated_at timestamptz;
alter table public.lookalike_domains add column if not exists reopened_at timestamptz;

alter table public.lookalike_domains drop constraint if exists lookalike_domains_case_status;
alter table public.lookalike_domains add constraint lookalike_domains_case_status check (case_status in ('new', 'reported', 'down', 'ours', 'unrelated'));

alter table public.lookalike_domains drop constraint if exists lookalike_domains_reported_to;
alter table public.lookalike_domains add constraint lookalike_domains_reported_to check (reported_to <@ array['registrar', 'host', 'ncsc', 'police']::text[]);

alter table public.lookalike_domains drop constraint if exists lookalike_domains_case_note;
alter table public.lookalike_domains add constraint lookalike_domains_case_note check (char_length(case_note) <= 1000);
