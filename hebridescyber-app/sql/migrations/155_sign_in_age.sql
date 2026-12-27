-- Migration 155: a sign-in stops working 30 days after it began (MB-08).
--
-- Every table's policy already asks session_meets_two_factor() (116, 146), so
-- the limit goes there: a browser left signed in on a lost device reads nothing
-- after that, however often it renewed its token. The API refuses the same
-- sign-ins (src/lib/signInAge.ts, which must name the same number of days).
--
-- In session_meets_two_factor() only the "30 days" line is new; the rest is as
-- 146 left it. To undo, re-run it from 146 and drop delete_old_sign_ins().
-- Safe to re-run.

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

-- The nightly retention job removes them, so Supabase itself stops renewing
-- them and accepting account changes from them. Until then they stay in
-- "Signed-in devices", where their owner can see them. Refresh tokens go with
-- the sign-in (Supabase's own foreign key).
create or replace function public.delete_old_sign_ins()
returns integer
language sql
security definer
set search_path = ''
as $$
  with ended as (
    delete from auth.sessions s
    where s.created_at <= now() - interval '30 days'
    returning 1
  )
  select count(*)::integer from ended;
$$;

revoke execute on function public.delete_old_sign_ins() from public, anon, authenticated;
grant execute on function public.delete_old_sign_ins() to service_role;
