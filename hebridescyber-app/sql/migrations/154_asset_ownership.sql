-- Migration 154: say whether each website on the asset list is ours to test (UP-02).
--
-- assets.ownership_mark is what a person decided:
--   ours         the customer's own
--   third_party  someone else's, such as a supplier's. Its public records and
--                certificate may be read; it is never scanned as a website
--   excluded     leave alone. Nothing is checked
--   null         nobody has decided
--
-- "Proved" is deliberately not a value. It is worked out from a current row in
-- verifications (src/lib/assetRegister/ownershipState.ts), so nobody can set it
-- by hand, and it ends by itself when the proof does.
--
-- asset_inventory.review_state gains third_party, so the found-hosts list and
-- the asset list say the same thing.
--
-- A site marked third_party or excluded can't be added to scheduled scans: the
-- browser writes monitored_targets itself, so the database has to refuse.
--
-- To undo: drop the trigger and function, then the three columns. The new
-- review_state value would need changing to 'rejected' first.
--
-- Idempotent: safe to re-run.

alter table public.assets add column if not exists ownership_mark text;
alter table public.assets add column if not exists ownership_set_at timestamptz;
alter table public.assets add column if not exists ownership_set_by uuid references auth.users (id) on delete set null;

alter table public.assets drop constraint if exists assets_ownership_mark_check;
alter table public.assets add constraint assets_ownership_mark_check
  check (ownership_mark is null or (kind = 'web_host' and ownership_mark in ('ours', 'third_party', 'excluded')));

create index if not exists assets_ownership_idx on public.assets (owner, ownership_mark) where ownership_mark is not null;

alter table public.asset_inventory drop constraint if exists asset_inventory_review_state_check;
alter table public.asset_inventory add constraint asset_inventory_review_state_check
  check (review_state in ('candidate', 'accepted', 'rejected', 'third_party'));

-- Carry over the decisions already made. No date or person: neither was kept on
-- the row. A rejected address that is also a monitored site is left undecided,
-- so this can't stop a scan that runs today.
update public.assets a
   set ownership_mark = case i.review_state when 'accepted' then 'ours' else 'excluded' end
  from public.asset_inventory i
 where a.ownership_mark is null
   and a.ownership_set_at is null
   and a.kind = 'web_host'
   and i.owner = a.owner
   and rtrim(lower(i.hostname), '.') = a.asset_key
   and (
     i.review_state = 'accepted'
     or (
       i.review_state = 'rejected'
       and not exists (
         select 1 from public.monitored_targets m
         where m.owner = a.owner
           and rtrim(lower(substring(m.target_url from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?([^/:?#]+)')), '.') = a.asset_key
       )
     )
   );

create or replace function public.refuse_marked_site()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
begin
  if exists (
    select 1 from public.assets a
    where a.owner = new.owner
      and a.kind = 'web_host'
      and a.asset_key = rtrim(lower(substring(new.target_url from '^[A-Za-z][A-Za-z0-9+.-]*://(?:[^/?#@]*@)?([^/:?#]+)')), '.')
      and a.ownership_mark in ('third_party', 'excluded')
  ) then
    raise exception 'This site is marked as not yours to test. Change that under Assets, then add it.' using errcode = 'P0001', hint = 'asset_marked';
  end if;
  return new;
end;
$$;

revoke all on function public.refuse_marked_site() from public, anon, authenticated;

drop trigger if exists monitored_targets_refuse_marked on public.monitored_targets;
create trigger monitored_targets_refuse_marked before insert or update of target_url on public.monitored_targets
  for each row execute function public.refuse_marked_site();
