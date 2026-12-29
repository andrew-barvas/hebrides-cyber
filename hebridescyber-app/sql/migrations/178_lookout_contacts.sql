-- Migration 178: who to contact at a Lookout customer (src/lib/lookoutContacts.ts).
--
--   gets_reports  emailed when a Lookout report is published. The email holds
--                 no findings, and a contact gets no access to the account.
--   urgent_order  the order we ring people about something urgent: 1 is first.
--                 Null: not on the call list. Two people can't share a place.
--
-- The route keeps an account to 10 contacts. The owner reads their own rows,
-- once two-step sign-in is complete (116); only the server writes.
--
-- Idempotent: safe to re-run.
create table if not exists public.lookout_contacts (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  name text not null check (char_length(name) between 1 and 120),
  role text not null default '' check (char_length(role) <= 120),
  email text check (char_length(email) between 3 and 254 and position('@' in email) > 1),
  phone text check (char_length(phone) between 7 and 40),
  gets_reports boolean not null default false,
  urgent_order smallint check (urgent_order between 1 and 10),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint lookout_contacts_reachable_check check (email is not null or phone is not null),
  constraint lookout_contacts_reports_need_email_check check (not gets_reports or email is not null),
  constraint lookout_contacts_calls_need_phone_check check (urgent_order is null or phone is not null)
);

alter table public.lookout_contacts enable row level security;

drop policy if exists "Users can view their own Lookout contacts" on public.lookout_contacts;
create policy "Users can view their own Lookout contacts"
  on public.lookout_contacts for select
  using (auth.uid() = owner);

drop policy if exists "Two-step sign-in must be complete" on public.lookout_contacts;
create policy "Two-step sign-in must be complete"
  on public.lookout_contacts as restrictive for all to authenticated
  using ((select public.session_meets_two_factor()))
  with check ((select public.session_meets_two_factor()));

create index if not exists lookout_contacts_owner_idx on public.lookout_contacts (owner);
create unique index if not exists lookout_contacts_urgent_order_idx
  on public.lookout_contacts (owner, urgent_order) where urgent_order is not null;
