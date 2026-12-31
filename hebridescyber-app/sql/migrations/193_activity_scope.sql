-- Migration 193:
--   api_keys.scopes   may hold activity:read, which lets a customer's own tools
--                     collect their activity log from /api/v1/activity. Never
--                     added to an existing key, or a default: the log names people.
--
-- Every scope from migration 183 is listed again, because the check is replaced
-- whole. The limit of 20 on one key stays.
--
-- Idempotent: safe to re-run.

alter table public.api_keys drop constraint if exists api_keys_scopes_check;
alter table public.api_keys
  add constraint api_keys_scopes_check check (
    cardinality(scopes) between 1 and 20
    and scopes <@ array['summary:read', 'scans:read', 'scans:write', 'findings:read', 'sites:read', 'sites:write', 'devices:read', 'threats:read', 'threats:write', 'software:write', 'activity:read', 'assistant:read', 'engagements:read']::text[]
  );
