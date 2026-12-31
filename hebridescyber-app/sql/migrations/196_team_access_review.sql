-- Migration 196: a team's owner confirms who should still have access.
--
--   teams.access_reviewed_at         when they last did. Who they confirmed is
--                                    in the activity log (audit_logs).
--   teams.access_review_months       how often to ask them: 3, 6, 12 or never.
--   teams.access_review_due_on       the day the next one is due.
--   teams.access_review_reminded_at  when we wrote about that one.
--
-- team_members_last_active() says when each member last used Hebrides Cyber.
-- The server alone may call it, for the team's owner.
--
-- Idempotent: safe to re-run.

alter table public.teams add column if not exists access_reviewed_at timestamptz;
alter table public.teams add column if not exists access_review_months smallint;
alter table public.teams add column if not exists access_review_due_on date;
alter table public.teams add column if not exists access_review_reminded_at timestamptz;

alter table public.teams drop constraint if exists teams_access_review_check;
alter table public.teams
  add constraint teams_access_review_check
  check ((access_review_months is null) = (access_review_due_on is null) and (access_review_months is null or access_review_months in (3, 6, 12)));

-- A sign-in is removed when they sign out, so last_sign_in_at counts too.
create or replace function public.team_members_last_active(p_team uuid)
returns table (user_id uuid, last_active timestamptz)
language sql
stable
security definer
set search_path = ''
as $$
  select m.user_id, greatest(u.last_sign_in_at, max(greatest(s.created_at, s.refreshed_at at time zone 'utc')))
  from public.team_members m
  join auth.users u on u.id = m.user_id
  left join auth.sessions s on s.user_id = m.user_id
  where m.team_id = p_team
  group by m.user_id, u.last_sign_in_at;
$$;

revoke execute on function public.team_members_last_active(uuid) from public, anon, authenticated;
grant execute on function public.team_members_last_active(uuid) to service_role;
