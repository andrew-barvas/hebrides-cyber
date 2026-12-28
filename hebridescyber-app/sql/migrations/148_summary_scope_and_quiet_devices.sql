-- Migration 148:
--   api_keys.scopes            may hold summary:read, for GET /api/v1/summary.
--                              Never added to an existing key, or a default.
--   agent_devices.quiet_notified_for
--                              the last_seen_at we've emailed the owner about
--                              (src/lib/deviceAgent/quietDevices.ts). A device
--                              that reports again gets a new last_seen_at, so
--                              the next silence is told apart without a reset.
--
-- Idempotent: safe to re-run.

alter table public.api_keys drop constraint if exists api_keys_scopes_check;
alter table public.api_keys
  add constraint api_keys_scopes_check check (
    cardinality(scopes) between 1 and 10
    and scopes <@ array['summary:read', 'scans:read', 'scans:write', 'findings:read', 'threats:read', 'threats:write']::text[]
  );

alter table public.agent_devices add column if not exists quiet_notified_for timestamptz;
