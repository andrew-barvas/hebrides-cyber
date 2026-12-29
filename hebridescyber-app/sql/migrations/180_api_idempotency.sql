-- Migration 180: safe retries for the public API (src/lib/idempotency.ts).
--
-- A caller that sends an Idempotency-Key header gets the first answer again
-- when it retries, instead of starting the work twice. One row a key:
--
--   key_hash, request_hash  SHA-256 only: never the key, nor the request.
--   state           'running' from the moment a request claims the key, 'done'
--                   once its answer is stored. The primary key is what lets
--                   only one of two simultaneous requests claim it.
--   response_*      the first answer, successful ones only.
--   created_at      when the key was claimed. It also marks whose claim it is,
--                   so a request that lost its claim can't change the next one's.
--
-- Rows are of no use after 24 hours; src/scripts/cleanup-retention.ts deletes them.
--
-- Idempotent: safe to re-run.
create table if not exists public.api_idempotency_keys (
  owner uuid not null references auth.users (id) on delete cascade,
  route text not null check (char_length(route) between 1 and 200),
  key_hash text not null check (key_hash ~ '^[0-9a-f]{64}$'),
  request_hash text not null check (request_hash ~ '^[0-9a-f]{64}$'),
  state text not null default 'running' check (state in ('running', 'done')),
  response_status smallint check (response_status between 200 and 299),
  response_body jsonb,
  created_at timestamptz not null default now(),
  primary key (owner, route, key_hash),
  check (state = 'running' or (response_status is not null and response_body is not null))
);

create index if not exists api_idempotency_keys_created_at_idx on public.api_idempotency_keys (created_at);

alter table public.api_idempotency_keys enable row level security;
-- No policies on purpose: service role only.
