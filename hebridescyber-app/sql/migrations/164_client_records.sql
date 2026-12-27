-- Migration 164: which client a site belongs to (MS-01, src/lib/clients.ts).
--
--   clients                       an agency's own list: a name, one contact and
--                                 whether it is archived. A label for the
--                                 account that made it. It gives nobody access.
--   monitored_targets.client_id   the one client a site belongs to, or none. The
--                                 key covers the owner too, so a site can never
--                                 point at another account's client, whoever
--                                 writes the row. Deleting a client leaves its
--                                 sites, with none.
--
-- At most 200 clients an account. clients is service role only: read and
-- changed through /api/account/clients.
--
-- Idempotent: safe to re-run.

create table if not exists public.clients (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  name text not null check (char_length(name) between 1 and 100),
  contact_name text check (char_length(contact_name) <= 100),
  contact_email text check (char_length(contact_email) <= 254),
  archived_at timestamptz,
  created_at timestamptz not null default now(),
  constraint clients_owner_id_key unique (owner, id)
);
create unique index if not exists clients_owner_name_idx on public.clients (owner, lower(name));
alter table public.clients enable row level security;
-- No policies on purpose: service role only.

create or replace function public.check_clients_limit()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  -- One at a time for an account, so two at once can't both take the last place.
  perform pg_advisory_xact_lock(hashtextextended('clients:' || new.owner::text, 0));
  if (select count(*) from public.clients where owner = new.owner) >= 200 then
    raise exception 'clients_limit' using errcode = 'check_violation';
  end if;
  return new;
end;
$$;
revoke all on function public.check_clients_limit() from public, anon, authenticated;

drop trigger if exists clients_limit on public.clients;
create trigger clients_limit before insert on public.clients
  for each row execute function public.check_clients_limit();

alter table public.monitored_targets add column if not exists client_id uuid;
alter table public.monitored_targets drop constraint if exists monitored_targets_client_fkey;
alter table public.monitored_targets add constraint monitored_targets_client_fkey
  foreign key (owner, client_id) references public.clients (owner, id) on delete set null (client_id);
create index if not exists monitored_targets_client_idx on public.monitored_targets (owner, client_id) where client_id is not null;
