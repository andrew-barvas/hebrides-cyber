-- Migration 187: systems found in a connected cloud account (SC-35).
--
-- A connected Azure or AWS account lists what it has open to the internet
-- (src/lib/cloudSystems). Each goes on the asset list with a new kind of
-- source, cloud_account, so people see where it came from.
--
--   asset_sources.source_name        what the customer calls it and where it
--                                    runs, such as "web-01, uksouth": an
--                                    address alone says little
--   cloud_credentials.systems_*      how the last look went, for the
--                                    Integrations page: when, how many, and
--                                    which services couldn't be read
--
-- Being listed never starts a scan: only a site the customer adds is scanned.
--
-- To undo: delete the cloud_account rows from both tables, put the two checks
-- back as migration 095 has them, then drop the columns.
--
-- Idempotent: safe to re-run.

alter table public.asset_sources drop constraint if exists asset_sources_source_check;
alter table public.asset_sources add constraint asset_sources_source_check
  check (source in ('monitored_target', 'scan_inventory', 'easm', 'scan_finding', 'agent_device', 'kit_item', 'cloud_account'));

alter table public.asset_sync_runs drop constraint if exists asset_sync_runs_source_check;
alter table public.asset_sync_runs add constraint asset_sync_runs_source_check
  check (source in ('monitored_target', 'scan_inventory', 'easm', 'scan_finding', 'agent_device', 'kit_item', 'cloud_account'));

alter table public.asset_sources add column if not exists source_name text;
alter table public.asset_sources drop constraint if exists asset_sources_source_name_check;
alter table public.asset_sources add constraint asset_sources_source_name_check check (length(source_name) <= 200);

alter table public.cloud_credentials add column if not exists systems_status text;
alter table public.cloud_credentials add column if not exists systems_checked_at timestamptz;
alter table public.cloud_credentials add column if not exists systems_found integer;
alter table public.cloud_credentials add column if not exists systems_unread text[] not null default '{}';
alter table public.cloud_credentials drop constraint if exists cloud_credentials_systems_status_check;
alter table public.cloud_credentials add constraint cloud_credentials_systems_status_check
  check (systems_status is null or systems_status in ('read', 'refused', 'failed'));
