-- Migration 194: API keys that stop working on a date.
--
--   api_keys.expires_at      when the key stops working. Null, as for every key
--                            made before this, means it works until revoked.
--   api_keys.expiry_notice   which email about it has gone: "soon" (14 days
--                            before) or "ended". Cleared when the date changes.
--
-- Enforced in src/lib/apiKeys.ts, set through /api/keys, and written about by
-- src/lib/apiKeyReminders.ts.
--
-- Idempotent: safe to re-run.

alter table public.api_keys add column if not exists expires_at timestamptz;
alter table public.api_keys add column if not exists expiry_notice text;

alter table public.api_keys drop constraint if exists api_keys_expiry_notice_check;
alter table public.api_keys
  add constraint api_keys_expiry_notice_check check (expiry_notice in ('soon', 'ended'));

-- The daily job looks only at keys that have a date.
create index if not exists api_keys_expires_at_idx on public.api_keys (expires_at) where expires_at is not null;
