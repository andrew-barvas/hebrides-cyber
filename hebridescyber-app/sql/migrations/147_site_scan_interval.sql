-- Migration 147: how often each monitored site is scanned, when the customer
-- wants it less often than their plan allows (src/lib/scanCadence.ts).
--
-- Null, the default, is the plan's own schedule. Customers can write their own
-- rows (026), so the check is what keeps other values out. The scheduler takes
-- the longer of this and the plan's interval, so it can never buy more scans.
--
-- Idempotent: safe to re-run.

alter table public.monitored_targets add column if not exists scan_every_days smallint;

alter table public.monitored_targets drop constraint if exists monitored_targets_scan_every_days_check;
alter table public.monitored_targets add constraint monitored_targets_scan_every_days_check
  check (scan_every_days is null or scan_every_days in (3, 7));
