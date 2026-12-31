-- Migration 188: the notices list in the app (src/lib/notices.ts). One row for
-- each person an alert was sent to.
--
--   person   who it is for: the account's owner, or a colleague it went to.
--   owner    the account it is about. Someone who leaves a team stops seeing
--            that account's notices, because the server checks this on every read.
--   kind     which message, by its id on the Alerts page (customerMessages.ts).
--   title    one line. Never a finding's detail, an address or a note.
--   path     the page to open, on this site only. Null when there is none.
--
-- Read and written by the server only: no policy, so row level security refuses
-- everyone else. Kept for 90 days (src/scripts/cleanup-retention.ts).
--
-- Idempotent: safe to re-run.
create table if not exists public.notices (
  id uuid primary key default gen_random_uuid(),
  person uuid not null references auth.users (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  kind text not null check (char_length(kind) between 1 and 60),
  title text not null check (char_length(title) between 1 and 200),
  path text check (path ~ '^/[^/\\]' and char_length(path) <= 500),
  created_at timestamptz not null default now(),
  read_at timestamptz
);

create index if not exists notices_person_idx on public.notices (person, created_at desc);
create index if not exists notices_unread_idx on public.notices (person) where read_at is null;
create index if not exists notices_owner_idx on public.notices (owner);
create index if not exists notices_created_idx on public.notices (created_at);

alter table public.notices enable row level security;
revoke all on public.notices from anon, authenticated;
grant all on public.notices to service_role;
