-- Two-step sign-in, checked by the database as well as the pages and the API.
--
-- This adds one rule to every table a signed-in person can reach: if they have
-- a verified second factor, this session must have used it (the token's "aal"
-- claim is "aal2"). It is a RESTRICTIVE policy, so it only ever takes access
-- away, on top of the table's own policies. Nothing changes for people without
-- a second factor, for visitors, or for the server (service role).
--
-- Left out: tables anyone can read without signing in.
--
-- A later migration that adds a policy for signed-in people must add this one
-- to the same table; twoStepSignIn.db.test.ts fails if it doesn't.
--
-- Safe to re-run.

-- SECURITY DEFINER because signed-in people can't read auth.mfa_factors. It
-- takes no argument and answers only about the caller. A missing claim counts
-- as not done.
create or replace function public.session_meets_two_factor()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce(auth.jwt() ->> 'aal', '') = 'aal2'
    or not exists (
      select 1
      from auth.mfa_factors f
      where f.user_id = auth.uid()
        and f.status = 'verified'
    );
$$;

revoke execute on function public.session_meets_two_factor() from public, anon;
grant execute on function public.session_meets_two_factor() to authenticated;

do $$
declare
  t record;
begin
  -- Give up rather than queue behind a long query and block the site. The
  -- whole migration is then undone and can be run again.
  perform set_config('lock_timeout', '5s', true);

  -- Fails here, not on every customer's request, if the function's owner
  -- can't read the factors.
  perform public.session_meets_two_factor();

  for t in
    select distinct p.tablename
    from pg_policies p
    where p.schemaname = 'public'
      and p.permissive = 'PERMISSIVE'
      and p.roles && '{public,authenticated}'::name[]
      and p.tablename not in ('blog_posts', 'rbac_permissions')
    order by 1
  loop
    execute format('drop policy if exists "Two-step sign-in must be complete" on public.%I', t.tablename);
    -- "(select ...)" makes Postgres work it out once per query, not per row.
    execute format(
      'create policy "Two-step sign-in must be complete" on public.%I '
      'as restrictive for all to authenticated '
      'using ((select public.session_meets_two_factor())) '
      'with check ((select public.session_meets_two_factor()))',
      t.tablename
    );
  end loop;
end $$;
