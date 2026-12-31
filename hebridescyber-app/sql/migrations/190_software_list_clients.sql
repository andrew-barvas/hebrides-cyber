-- Migration 190: which of an agency's clients a software parts list is for
-- (src/lib/softwareListClients.ts). Null, as every list starts, is nobody's.
--
-- Deleting a client keeps the list and only clears this column, never owner.
-- Both columns are in the key, so a list can't point at another account's client.
--
-- Idempotent: safe to re-run.

alter table public.software_lists add column if not exists client_id uuid;

alter table public.software_lists drop constraint if exists software_lists_client_fk;
alter table public.software_lists
  add constraint software_lists_client_fk
  foreign key (client_id, owner) references public.clients (id, owner) on delete set null (client_id);

create index if not exists software_lists_client_idx on public.software_lists (client_id) where client_id is not null;
