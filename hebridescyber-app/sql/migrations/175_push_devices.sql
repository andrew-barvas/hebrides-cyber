-- Migration 175: browsers and phones that asked for urgent alerts
-- (src/lib/pushAlerts.ts).
--
-- One row a browser. endpoint is the address its maker gave it; p256dh and auth
-- are the browser's own keys, so only it can read a message. session_id is the
-- sign-in that switched it on: once that ends, nothing more is sent.
--
-- Read and written by the server only: no policy, so row level security refuses
-- everyone else.
--
-- Idempotent: safe to re-run.
create table if not exists public.push_devices (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  session_id uuid not null,
  endpoint text not null unique check (endpoint like 'https://%' and length(endpoint) <= 2000),
  p256dh text not null check (length(p256dh) <= 200),
  auth text not null check (length(auth) <= 100),
  device text check (length(device) <= 100),
  created_at timestamptz not null default now()
);

create index if not exists push_devices_owner_idx on public.push_devices (owner);

alter table public.push_devices enable row level security;
revoke all on public.push_devices from anon, authenticated;
grant all on public.push_devices to service_role;
