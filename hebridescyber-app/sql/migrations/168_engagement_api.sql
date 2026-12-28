-- Migration 168:
--   webhooks.events   may hold the three engagement events. No existing webhook
--                     is subscribed to any of them.
--   api_keys.scopes   may hold engagements:read, for /api/v1/engagements. Never
--                     added to an existing key, or a default.
--
-- Every scope is listed again, assistant:read (165) included, because the check
-- is replaced whole. The limit of 20 on one key stays.
--
-- Idempotent: safe to re-run.

alter table public.webhooks drop constraint if exists webhooks_events_check;
alter table public.webhooks
  add constraint webhooks_events_check check (
    cardinality(events) between 1 and 10
    and events <@ array['scan.completed', 'scan.failed', 'findings.new', 'threat.exposure.opened', 'threat.exposure.changed', 'threat.exposure.resolved', 'engagement.finding_confirmed', 'engagement.report_published', 'engagement.retest_recorded']::text[]
  );

alter table public.api_keys drop constraint if exists api_keys_scopes_check;
alter table public.api_keys
  add constraint api_keys_scopes_check check (
    cardinality(scopes) between 1 and 20
    and scopes <@ array['summary:read', 'scans:read', 'scans:write', 'findings:read', 'sites:read', 'sites:write', 'devices:read', 'threats:read', 'threats:write', 'assistant:read', 'engagements:read']::text[]
  );
