-- Migration 121: the customer decides which hosts we found are theirs.
--
-- asset_inventory.review_state:
--   candidate  found by us, waiting for a decision. Scans read its public
--              certificate records, DNS and certificate, and look for a DNS
--              record left pointing at a deleted cloud service, nothing else
--   accepted   the customer's own. Scans also check it as a website
--   rejected   not theirs, or not wanted. Hidden, never contacted or alerted on
--
-- Every host already in the table counts as accepted, so nothing we check today
-- stops being checked. A host the customer scans as a site of its own (kind
-- 'domain') is accepted by that act; the trigger does it, because the sync's
-- upsert deliberately never names this column.
--
-- Clients read it under the table's existing policies; only the service role
-- writes (/api/estate/review).
--
-- Idempotent: safe to re-run.

do $$
begin
  if not exists (
    select 1 from information_schema.columns
    where table_schema = 'public' and table_name = 'asset_inventory' and column_name = 'review_state'
  ) then
    alter table public.asset_inventory add column review_state text not null default 'accepted';
    alter table public.asset_inventory alter column review_state set default 'candidate';
  end if;
end $$;

alter table public.asset_inventory drop constraint if exists asset_inventory_review_state_check;
alter table public.asset_inventory add constraint asset_inventory_review_state_check check (review_state in ('candidate', 'accepted', 'rejected'));

create or replace function public.accept_scanned_host()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
begin
  if new.kind = 'domain' then
    new.review_state := 'accepted';
  end if;
  return new;
end;
$$;

drop trigger if exists asset_inventory_accept_scanned on public.asset_inventory;
create trigger asset_inventory_accept_scanned before insert or update of kind on public.asset_inventory
  for each row execute function public.accept_scanned_host();
