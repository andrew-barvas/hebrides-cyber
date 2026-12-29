-- Migration 184: each site address's newest scan, in one read.
--
--   latest_scans (view)
--       the newest scan of every address an account has scanned, for each
--       status. Pages and reports used to look for it among the account's
--       newest few hundred scans, so on a busy account a site scanned less
--       often was treated as if it had never been (src/lib/latestScans.ts).
--       It runs with the reader's own rights, so the policies on scans decide
--       what each person sees, exactly as if they had read that table.
--   scans_owner_url_idx, scans_owner_created_idx
--       scans had no index on its owner, so every "this account's scans" read
--       went through everybody's.
--
-- Reads and indexes only: no row changes. Idempotent: safe to re-run.

create index if not exists scans_owner_url_idx on public.scans (owner, target_url, status, created_at desc, id desc);
create index if not exists scans_owner_created_idx on public.scans (owner, created_at desc, id desc);

create or replace view public.latest_scans with (security_invoker = true) as
  select distinct on (owner, target_url, status) id, owner, target_url, status, created_at
  from public.scans
  order by owner, target_url, status, created_at desc, id desc;

revoke all on public.latest_scans from public, anon, authenticated;
grant select on public.latest_scans to authenticated, service_role;
