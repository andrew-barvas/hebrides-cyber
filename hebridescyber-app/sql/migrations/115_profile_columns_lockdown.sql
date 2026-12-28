-- Which columns of public.users a signed-in person may write themselves.
--
-- The browser may now change only the two fields that describe the person.
-- email, stripe_customer_id, onboarding_email_sent and is_admin are written by
-- the server (service role) and handle_new_user(), neither of which this
-- affects. The row policy stays as it is.
--
-- Any address that no longer matches the one the person signs in with is put
-- back. To list such rows first:
--   select u.id from public.users u join auth.users a on a.id = u.id
--   where lower(u.email) is distinct from lower(a.email);
--
-- Safe to re-run.

revoke update on public.users from anon, authenticated;
grant update (full_name, company_name) on public.users to authenticated;

update public.users u
set email = a.email
from auth.users a
where a.id = u.id
  and a.email is not null
  and u.email is distinct from a.email;
