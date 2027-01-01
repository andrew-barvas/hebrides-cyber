-- Migration 205: the email domains a team takes people from.
--
--   teams.invite_domains   lowercase, exact, at most 10. Empty: anyone can be
--                          invited, as before.
--
-- Checked by the server when someone is invited and again when they accept
-- (src/lib/inviteDomains.ts). Nobody already on a team is affected.
--
-- Idempotent: safe to re-run.

alter table public.teams add column if not exists invite_domains text[] not null default '{}';

alter table public.teams drop constraint if exists teams_invite_domains_check;
alter table public.teams add constraint teams_invite_domains_check check (cardinality(invite_domains) <= 10);
