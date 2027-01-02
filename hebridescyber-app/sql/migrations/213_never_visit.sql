-- Migration 213: the pages of a monitored site our scans must never visit
-- (src/lib/leftOut.ts), such as an admin area or a link that places an order.
--
-- Empty, the default, leaves nothing out. Customers can write their own rows
-- (026), so the check keeps the list to a size a scan can use. What each entry
-- may say is checked by POST /api/account/never-visit; the scanner copes with
-- any text, and then leaves out more rather than less.
--
-- Idempotent: safe to re-run.

alter table public.monitored_targets add column if not exists never_visit text[] not null default '{}';

alter table public.monitored_targets drop constraint if exists monitored_targets_never_visit_check;
alter table public.monitored_targets add constraint monitored_targets_never_visit_check
  check (cardinality(never_visit) <= 50 and octet_length(array_to_string(never_visit, '', '')) <= 10000 and array_position(never_visit, null) is null);
