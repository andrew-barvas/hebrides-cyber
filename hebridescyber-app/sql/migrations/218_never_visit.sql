-- Migration 218: the pages of a monitored site our scans must never visit
-- (src/lib/leftOut.ts), such as an admin area or a link that places an order.
--
-- Empty, the default, leaves nothing out. Customers can write their own rows
-- (026), so the check keeps the list to a size a scan can use. What each entry
-- may say is checked by POST /api/account/never-visit; the scanner copes with
-- any text, and then leaves out more rather than less.
--
-- never_visit_since is when the list last gained an entry. A finding last seen
-- before then may have been on a page we no longer visit, so its absence isn't
-- a fix (findingLifecycle.ts). A trigger keeps it, whoever writes the row.
--
-- Idempotent: safe to re-run.

alter table public.monitored_targets add column if not exists never_visit text[] not null default '{}';

alter table public.monitored_targets drop constraint if exists monitored_targets_never_visit_check;
alter table public.monitored_targets add constraint monitored_targets_never_visit_check
  check (cardinality(never_visit) <= 50 and octet_length(array_to_string(never_visit, '', '')) <= 10000 and array_position(never_visit, null) is null);

alter table public.monitored_targets add column if not exists never_visit_since timestamptz;

create or replace function public.keep_never_visit_since() returns trigger
language plpgsql set search_path = '' as $$
begin
  if tg_op = 'INSERT' then
    new.never_visit_since := case when new.never_visit = '{}' then null else pg_catalog.now() end;
  elsif new.never_visit <@ old.never_visit then
    new.never_visit_since := old.never_visit_since;
  else
    new.never_visit_since := pg_catalog.now();
  end if;
  return new;
end;
$$;

drop trigger if exists monitored_targets_never_visit_since on public.monitored_targets;
create trigger monitored_targets_never_visit_since
  before insert or update of never_visit, never_visit_since on public.monitored_targets
  for each row execute function public.keep_never_visit_since();
