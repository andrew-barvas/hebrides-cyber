-- Migration 209: events a customer's monitoring system didn't accept, kept until
-- it does (src/lib/siemWaiting.ts).
--
--   siem_waiting                   one row per connection and event. It goes when
--                                  their system accepts it, or after 7 days.
--   siem_integrations.failing_told_at
--                                  when we last told the owner a connection is
--                                  failing. Once for each time it fails.
--
-- The activity log isn't copied here: a connection keeps its place in it.
--
-- Read and written by the server only: no policy, so row level security refuses
-- everyone else.
--
-- Idempotent: safe to re-run.

alter table public.siem_integrations add column if not exists failing_told_at timestamptz;

create table if not exists public.siem_waiting (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  integration_id uuid not null references public.siem_integrations (id) on delete cascade,
  event_type text not null check (char_length(event_type) between 1 and 100),
  payload jsonb not null,
  created_at timestamptz not null default now()
);
create index if not exists siem_waiting_next_idx on public.siem_waiting (integration_id, created_at, id);
create index if not exists siem_waiting_owner_idx on public.siem_waiting (owner);
create index if not exists siem_waiting_created_idx on public.siem_waiting (created_at);

alter table public.siem_waiting enable row level security;
revoke all on public.siem_waiting from anon, authenticated;
grant all on public.siem_waiting to service_role;
