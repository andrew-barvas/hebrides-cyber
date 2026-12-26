-- PL-35: see and end your own sign-ins, and a team that asks for two-step
-- sign-in.
--
-- Two rules, each added where every table's policy already looks:
--   * session_meets_two_factor() (migration 116) also needs the sign-in to
--     still exist. The API asks Supabase that on every request already; without
--     this, a token taken from an ended sign-in could read the database
--     directly until it expired, up to an hour later.
--   * caller_team_ids() and caller_can_view_owner(), which every team policy
--     goes through, leave out a team whose date has passed when the caller has
--     no verified second factor. One who has it must already have used it (116).
-- The owner isn't a member of their own team, so the rule can't shut them out.
--
-- To undo: re-run those functions from 116, 007 and 092. Setting
-- two_step_required_from to null turns the team rule off for that team.
--
-- Safe to re-run.

do $$
begin
  -- Give up rather than queue behind a long query and block the site.
  perform set_config('lock_timeout', '5s', true);
  -- Fails here, not when a customer presses the button.
  if not (has_table_privilege('auth.sessions', 'select') and has_table_privilege('auth.sessions', 'delete')) then
    raise exception 'this role cannot read and end sign-ins in auth.sessions';
  end if;
end $$;

alter table public.teams add column if not exists two_step_required_from timestamptz;
comment on column public.teams.two_step_required_from is
  'From this moment members without two-step sign-in can''t reach the team''s data. Null: not asked for.';

-- ---------------------------------------------------------------------------
-- An ended sign-in stops at once
-- ---------------------------------------------------------------------------
create or replace function public.session_meets_two_factor()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select (
    coalesce(auth.jwt() ->> 'aal', '') = 'aal2'
    or not exists (
      select 1
      from auth.mfa_factors f
      where f.user_id = auth.uid()
        and f.status = 'verified'
    )
  )
  -- Tokens are signed, so nobody can take this claim out of theirs; one
  -- without it wasn't issued for a sign-in.
  and (
    auth.jwt() ->> 'session_id' is null
    or exists (
      select 1
      from auth.sessions s
      where s.id = (auth.jwt() ->> 'session_id')::uuid
        and s.user_id = auth.uid()
    )
  );
$$;

revoke execute on function public.session_meets_two_factor() from public, anon;
grant execute on function public.session_meets_two_factor() to authenticated;

-- ---------------------------------------------------------------------------
-- A team that asks for two-step sign-in
-- ---------------------------------------------------------------------------
create or replace function public.has_two_step(p_user uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (select 1 from auth.mfa_factors f where f.user_id = p_user and f.status = 'verified');
$$;

create or replace function public.team_members_without_two_step(p_team uuid)
returns setof uuid
language sql
stable
security definer
set search_path = ''
as $$
  select m.user_id
  from public.team_members m
  where m.team_id = p_team and not public.has_two_step(m.user_id);
$$;

create or replace function public.caller_team_ids()
returns setof uuid
language sql
security definer
stable
set search_path = public
as $$
  select m.team_id
  from public.team_members m
  join public.teams t on t.id = m.team_id
  where m.user_id = auth.uid()
    and (t.two_step_required_from is null or t.two_step_required_from > now() or public.has_two_step(auth.uid()));
$$;

create or replace function public.caller_can_view_owner(p_owner uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select p_owner is not null and auth.uid() is not null and (
    p_owner = auth.uid()
    or exists (
      select 1 from public.teams t
      where t.owner_id = p_owner and t.id in (select public.caller_team_ids())
    )
  );
$$;

-- ---------------------------------------------------------------------------
-- Your own sign-ins (the server passes the signed-in person's id)
-- ---------------------------------------------------------------------------
create or replace function public.account_sessions(p_user uuid)
returns table (id uuid, created_at timestamptz, last_active timestamptz, user_agent text, two_step boolean)
language sql
stable
security definer
set search_path = ''
as $$
  select s.id, s.created_at, greatest(s.created_at, s.refreshed_at at time zone 'utc'), s.user_agent, coalesce(s.aal::text = 'aal2', false)
  from auth.sessions s
  where s.user_id = p_user and (s.not_after is null or s.not_after > now())
  order by 3 desc
  limit 100;
$$;

-- p_session null: all of them. Never p_keep, the one asking. Refresh tokens go
-- with the sign-in (Supabase's own foreign key).
create or replace function public.end_account_sessions(p_user uuid, p_session uuid, p_keep uuid)
returns integer
language sql
security definer
set search_path = ''
as $$
  with ended as (
    delete from auth.sessions s
    where s.user_id = p_user
      and (p_session is null or s.id = p_session)
      and s.id is distinct from p_keep
    returning 1
  )
  select count(*)::integer from ended;
$$;

do $$
declare
  f text;
begin
  foreach f in array array[
    'has_two_step(uuid)',
    'team_members_without_two_step(uuid)',
    'account_sessions(uuid)',
    'end_account_sessions(uuid, uuid, uuid)'
  ] loop
    execute format('revoke execute on function public.%s from public, anon, authenticated', f);
    execute format('grant execute on function public.%s to service_role', f);
  end loop;
end $$;
