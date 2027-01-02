-- Migration 221: emails our provider didn't accept, kept until it does or for
-- 3 days (src/lib/emailWaiting.ts).
--
--   email_waiting  one row per email. Two about the same thing (`topic`, such as
--                  a site's latest scan) share a row, so only the latest is sent.
--                  Who it goes to is their user id: the address is looked up when
--                  it is sent, so a changed one is used and a leaver gets nothing.
--
-- Read and written by the server only: no policy, so row level security refuses
-- everyone else.
--
-- Idempotent: safe to re-run.

create table if not exists public.email_waiting (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  person uuid not null references auth.users (id) on delete cascade,
  topic text not null check (char_length(topic) between 1 and 400),
  subject text not null,
  html text not null,
  attempts integer not null default 1 check (attempts >= 0),
  -- New each time the row is replaced, so a run that has just sent the old one
  -- doesn't remove the new one.
  version uuid not null default gen_random_uuid(),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  unique (owner, person, topic)
);
create index if not exists email_waiting_expires_idx on public.email_waiting (expires_at);
create index if not exists email_waiting_person_idx on public.email_waiting (person);

alter table public.email_waiting enable row level security;
revoke all on public.email_waiting from anon, authenticated;
grant all on public.email_waiting to service_role;
