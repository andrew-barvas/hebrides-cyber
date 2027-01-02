-- Migration 220: Slack and Microsoft Teams alerts a channel didn't accept, kept
-- until it does or for 3 days (src/lib/chatWaiting.ts).
--
--   chat_waiting   one row per message. Two about the same thing (`topic`, such
--                  as one site going down and coming back) share a row, so only
--                  the latest is sent.
--
-- Read and written by the server only: no policy, so row level security refuses
-- everyone else.
--
-- Idempotent: safe to re-run.

create table if not exists public.chat_waiting (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  channel text not null check (channel in ('slack', 'teams')),
  topic text not null check (char_length(topic) between 1 and 400),
  message jsonb not null,
  attempts integer not null default 1 check (attempts >= 0),
  -- New each time the row is replaced, so a run that has just sent the old one
  -- doesn't remove the new one.
  version uuid not null default gen_random_uuid(),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  unique (owner, channel, topic)
);
create index if not exists chat_waiting_expires_idx on public.chat_waiting (expires_at);

alter table public.chat_waiting enable row level security;
revoke all on public.chat_waiting from anon, authenticated;
grant all on public.chat_waiting to service_role;
