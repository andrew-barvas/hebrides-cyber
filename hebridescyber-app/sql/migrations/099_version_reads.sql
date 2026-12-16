-- Migration 099: a recheck reads versions and nothing else.
--
-- "Check it's fixed" (097) and the same-day KEV recheck (098) used to run the
-- whole passive suite and store the result as an ordinary completed scan. They
-- now only read versions (src/lib/versionRecheck.ts), which is far too little
-- to be shown as a scan: no findings would look like a clean site. So:
--
--   scans.status 'rechecked'  a finished recheck. Every page, report and alert
--                             that asks for a site's latest 'completed' scan
--                             passes it by.
--   version_reads             what the recheck read, kept apart from
--                             scan_results, so a report opened by scan id finds
--                             no result instead of an empty, clean-looking one.
--
-- Service role only: a client can insert its own scans rows, so evidence kept
-- there could be forged. Nothing in the browser reads this table.
--
-- Rechecks finished before this migration keep their full result.
--
-- Idempotent, safe to re-run.

alter table public.scans drop constraint if exists scans_status_check;
alter table public.scans
  add constraint scans_status_check check (status in ('pending', 'queued', 'running', 'completed', 'failed', 'rechecked'));

create table if not exists public.version_reads (
  scan_id uuid primary key references public.scans (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  evidence jsonb not null,
  read_at timestamptz not null default now()
);

create index if not exists version_reads_read_at_idx on public.version_reads (read_at);

-- No policies: no client access at all.
alter table public.version_reads enable row level security;
