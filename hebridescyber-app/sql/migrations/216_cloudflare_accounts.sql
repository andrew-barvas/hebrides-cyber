-- Migration 216: a Cloudflare account can be connected, so the names in its DNS
-- go on the asset list (src/lib/cloudSystems/cloudflare.ts). Its token is sealed
-- and read like the other cloud accounts' details (030, 187).
--
-- To undo: delete the cloudflare rows, then put the check back as 030 has it.
--
-- Idempotent: safe to re-run.

alter table public.cloud_credentials drop constraint if exists cloud_credentials_provider_check;
alter table public.cloud_credentials add constraint cloud_credentials_provider_check
  check (provider in ('aws', 'azure', 'gcp', 'cloudflare'));
