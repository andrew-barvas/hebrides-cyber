-- Migration 153:
--   webhooks.events   may hold scan.failed and findings.new. No existing
--                     webhook is subscribed to either.
--   api_keys.scopes   may hold sites:read, sites:write and devices:read, for
--                     /api/v1/sites and /api/v1/devices. Never added to an
--                     existing key, or a default.
--
-- Idempotent: safe to re-run.

alter table public.webhooks drop constraint if exists webhooks_events_check;
alter table public.webhooks
  add constraint webhooks_events_check check (
    cardinality(events) between 1 and 10
    and events <@ array['scan.completed', 'scan.failed', 'findings.new', 'threat.exposure.opened', 'threat.exposure.changed', 'threat.exposure.resolved']::text[]
  );

alter table public.api_keys drop constraint if exists api_keys_scopes_check;
alter table public.api_keys
  add constraint api_keys_scopes_check check (
    cardinality(scopes) between 1 and 10
    and scopes <@ array['summary:read', 'scans:read', 'scans:write', 'findings:read', 'sites:read', 'sites:write', 'devices:read', 'threats:read', 'threats:write']::text[]
  );
