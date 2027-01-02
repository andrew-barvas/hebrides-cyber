-- Migration 214: pages an on-call service (PagerDuty or Opsgenie) didn't accept,
-- kept until it does (src/lib/oncallWaiting.ts).
--
--   oncall_waiting                 one row per connection and problem, holding the
--                                  latest thing to say about it: open it, or close
--                                  it. It goes once accepted, when it expires, or
--                                  when the connection is removed.
--   ticket_integrations.last_error / failing_since / failing_told_at
--                                  why the last page wasn't accepted, since when,
--                                  and when we last told the owner. Only on-call
--                                  rows use these.
--
-- Read and written by the server only: no policy, so row level security refuses
-- everyone else.
--
-- Idempotent: safe to re-run.

alter table public.ticket_integrations add column if not exists last_error text;
alter table public.ticket_integrations add column if not exists failing_since timestamptz;
alter table public.ticket_integrations add column if not exists failing_told_at timestamptz;

create table if not exists public.oncall_waiting (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  integration_id uuid not null references public.ticket_integrations (id) on delete cascade,
  dedup_key text not null check (char_length(dedup_key) between 1 and 200),
  action text not null check (action in ('open', 'close')),
  page jsonb,
  attempts integer not null default 0 check (attempts >= 0),
  -- New each time the row is replaced, so a run that has just sent the old one
  -- doesn't remove the new one.
  version uuid not null default gen_random_uuid(),
  expires_at timestamptz not null,
  created_at timestamptz not null default now(),
  unique (integration_id, dedup_key),
  check (action = 'close' or page is not null)
);
create index if not exists oncall_waiting_owner_idx on public.oncall_waiting (owner);
create index if not exists oncall_waiting_expires_idx on public.oncall_waiting (expires_at);

alter table public.oncall_waiting enable row level security;
revoke all on public.oncall_waiting from anon, authenticated;
grant all on public.oncall_waiting to service_role;
