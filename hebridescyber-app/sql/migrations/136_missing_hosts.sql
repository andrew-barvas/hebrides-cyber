-- Migration 136: notice when one of a customer's own hosts disappears.
--
-- On asset_inventory, for hosts the customer has accepted
-- (src/lib/missingHosts.ts, run by the discovery sweep):
--   dns_answered_at      we have seen this name in DNS. Set the first time, and
--                        again when it comes back. A name never seen can't go missing
--   missing_since        when a check first found it gone; cleared when it answers
--   missing_notified_at  the owner has been told, or doesn't get this alert
--
-- Clients read them under the table's existing policies; only the service role
-- writes. The columns are nullable with no default, so nothing is rewritten.
--
-- Idempotent: safe to re-run.

alter table public.asset_inventory
  add column if not exists dns_answered_at timestamptz,
  add column if not exists missing_since timestamptz,
  add column if not exists missing_notified_at timestamptz;
