-- 119: let Lookout customers add monitored sites.
--
-- monitored_targets_cap() (063) gives 0 to any plan it doesn't name, and it
-- didn't name the Lookout plans, so the insert policy (047) refused a paying
-- Lookout customer's first site. Essentials gets 3 and Assured 10 (OT-42, to be
-- reviewed after the first pilot). Every other plan keeps its limit.
--
-- src/lib/entitlements.ts holds the same numbers for the app, and
-- tests/db/entitlements.db.test.ts fails when the two disagree.
-- Idempotent: create or replace.
create or replace function public.monitored_targets_cap(p_owner uuid)
returns integer
language sql
stable
as $$
  select coalesce(
    (
      select case s.plan
        when 'tier_a' then 15
        when 'agency' then 15
        when 'lookout_assured' then 10
        when 'lookout_essentials' then 3
        when 'pro' then 3
        when 'basic' then 1
        else 0
      end
      from public.subscriptions s
      where s.owner = p_owner and s.status = 'active'
    ),
    0
  );
$$;

grant execute on function public.monitored_targets_cap(uuid) to authenticated;
