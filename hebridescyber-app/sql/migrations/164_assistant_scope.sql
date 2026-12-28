-- Migration 164:
--   api_keys.scopes   may hold assistant:read, which lets a key be used by the
--                     customer's own AI assistant at /api/mcp (read-only).
--                     Never added to an existing key, or a default.
--
-- Every scope from migration 153 is listed again, because the check is replaced
-- whole. The limit on how many goes from 10 to 20, so the next scope doesn't
-- have to raise it.
--
-- Idempotent: safe to re-run.

alter table public.api_keys drop constraint if exists api_keys_scopes_check;
alter table public.api_keys
  add constraint api_keys_scopes_check check (
    cardinality(scopes) between 1 and 20
    and scopes <@ array['summary:read', 'scans:read', 'scans:write', 'findings:read', 'sites:read', 'sites:write', 'devices:read', 'threats:read', 'threats:write', 'assistant:read']::text[]
  );
