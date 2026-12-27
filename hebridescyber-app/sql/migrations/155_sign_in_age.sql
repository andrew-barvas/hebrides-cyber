-- Migration 155: a sign-in stops working 30 days after it began (MB-08).
--
-- Every table's policy already asks session_meets_two_factor() (116, 146), so
-- the limit goes there: a browser left signed in on a lost device reads nothing
-- after that, however often it renewed its token. The API refuses the same
-- sign-ins (src/lib/signInAge.ts, which must name the same number of days).
-- account_sessions() leaves them out of "Signed-in devices" too.
--
-- Only the two "30 days" lines are new; the rest is as 146 left it.
-- To undo, re-run both functions from 146. Safe to re-run.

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
        and (s.created_at is null or s.created_at > now() - interval '30 days')
    )
  );
$$;

revoke execute on function public.session_meets_two_factor() from public, anon;
grant execute on function public.session_meets_two_factor() to authenticated;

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
    and (s.created_at is null or s.created_at > now() - interval '30 days')
  order by 3 desc
  limit 100;
$$;

revoke execute on function public.account_sessions(uuid) from public, anon, authenticated;
grant execute on function public.account_sessions(uuid) to service_role;
