-- Migration 127: device agent tokens that expire and renew (AG-02).
--
-- A device's token is replaced at each report. The new one is handed out in
-- the answer and kept beside the current one until the device first uses it,
-- so a lost answer costs nothing. From then on the old token is retired, and
-- using it again later is a sign that somebody has a copy.
--
--   agent_devices.token_expires_at   no accepted report by then: refused
--   agent_devices.token_issued_at    when the current token was made
--   agent_devices.next_token_*       handed out, not used yet
--   agent_devices.token_reused_at    when a retired token was last tried
--   agent_retired_tokens             hashes of replaced tokens, kept 90 days
--
-- Only hashes are stored, as in 086. A device enrolled before this gets 30
-- days from today, so nothing that reports stops working.
--
-- Idempotent: safe to re-run.

alter table public.agent_devices
  add column if not exists token_expires_at timestamptz not null default (now() + interval '30 days'),
  add column if not exists token_issued_at timestamptz,
  add column if not exists next_token_hash text check (next_token_hash ~ '^[0-9a-f]{64}$'),
  add column if not exists next_token_prefix text check (length(next_token_prefix) between 1 and 16),
  add column if not exists next_token_issued_at timestamptz,
  add column if not exists token_reused_at timestamptz;

update public.agent_devices set token_issued_at = created_at where token_issued_at is null;
alter table public.agent_devices alter column token_issued_at set default now();
alter table public.agent_devices alter column token_issued_at set not null;

create unique index if not exists agent_devices_next_token_idx on public.agent_devices (next_token_hash) where next_token_hash is not null;

create table if not exists public.agent_retired_tokens (
  token_hash text primary key check (token_hash ~ '^[0-9a-f]{64}$'),
  device_id uuid not null references public.agent_devices (id) on delete cascade,
  retired_at timestamptz not null default now()
);
create index if not exists agent_retired_tokens_device_idx on public.agent_retired_tokens (device_id, retired_at);

alter table public.agent_retired_tokens enable row level security;
-- No policies on purpose: service-role only.

-- The device used its new token: make it the current one and retire the old
-- one, in one step. False when p_next_hash is no longer waiting (another
-- request got there first, or the device was revoked).
create or replace function public.promote_agent_token(p_device uuid, p_next_hash text)
returns boolean
language plpgsql
security definer
set search_path = public
as $$
declare
  v_old text;
begin
  select token_hash into v_old from public.agent_devices
    where id = p_device and next_token_hash = p_next_hash and revoked_at is null
    for update;
  if v_old is null then
    return false;
  end if;
  insert into public.agent_retired_tokens (token_hash, device_id) values (v_old, p_device)
    on conflict (token_hash) do nothing;
  update public.agent_devices
    set token_hash = next_token_hash, token_prefix = next_token_prefix, token_issued_at = next_token_issued_at,
        next_token_hash = null, next_token_prefix = null, next_token_issued_at = null
    where id = p_device;
  delete from public.agent_retired_tokens where device_id = p_device and retired_at < now() - interval '90 days';
  return true;
end;
$$;

revoke all on function public.promote_agent_token(uuid, text) from public, anon, authenticated;
grant execute on function public.promote_agent_token(uuid, text) to service_role;
