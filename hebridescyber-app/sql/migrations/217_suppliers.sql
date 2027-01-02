-- Migration 217: a register of the companies an account relies on, and security
-- questionnaires that arrive as Word files.
--
--   suppliers                who they are, what of ours they can reach, how much
--                            we depend on them, and when their security was last
--                            reviewed. It is the customer's own record: nothing
--                            here is measured or scored by us.
--     reaches                what they hold or can get to
--     certificates           [{name, expiresOn}] the evidence they have given
--     contract_terms         whether the contract covers security (null: not said)
--     next_review_on         worked out from the last review and how often
--     reminded_on            the day of the last reminder about this supplier, so
--                            each date is written about once
--                            (src/lib/suppliers/reminders.ts)
--   questionnaires.source_format  also "docx"
--
-- An account and its team read; writes go through /api/suppliers (service role).
--
-- Idempotent: safe to re-run.

create table if not exists public.suppliers (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  name text not null check (char_length(btrim(name)) between 1 and 120),
  service text check (char_length(service) <= 200),
  reaches text[] not null default '{}' check (reaches <@ array['personal_data', 'payment_data', 'business_data', 'systems', 'premises']),
  importance text not null default 'medium' check (importance in ('high', 'medium', 'low')),
  contract_terms boolean,
  certificates jsonb not null default '[]'::jsonb check (jsonb_typeof(certificates) = 'array' and octet_length(certificates::text) <= 4000),
  notes text check (char_length(notes) <= 1000),
  last_reviewed_on date,
  review_every_months integer check (review_every_months between 1 and 36),
  next_review_on date generated always as ((last_reviewed_on + make_interval(months => review_every_months))::date) stored,
  reminded_on date,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists suppliers_owner_idx on public.suppliers (owner);

alter table public.suppliers enable row level security;

drop policy if exists "Account and team can view suppliers" on public.suppliers;
create policy "Account and team can view suppliers"
  on public.suppliers for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Two-step sign-in must be complete" on public.suppliers;
create policy "Two-step sign-in must be complete"
  on public.suppliers as restrictive for all to authenticated
  using ((select public.session_meets_two_factor()))
  with check ((select public.session_meets_two_factor()));

-- No insert, update or delete policy: writes are service-role only.

alter table public.questionnaires drop constraint if exists questionnaires_source_format_check;
alter table public.questionnaires add constraint questionnaires_source_format_check check (source_format in ('xlsx', 'csv', 'docx'));
