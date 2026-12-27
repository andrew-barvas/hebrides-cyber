-- Migration 162: people who follow part of the public threat list by email
-- without an account (src/lib/threatWatch/threatFollows.ts).
--
--   query         the filters, as they appear in the address of /threats
--   token         proves an email reached the address: it starts and stops the emails
--   confirmed_at  when they agreed. Nothing but the confirmation is sent before
--                 that, and a row still without it after a week is deleted.
--   seen          what has been listed already, so nothing is sent twice
--
-- Not linked to an account: the address may not have one.
-- Service-role only. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.threat_follows (
  id uuid primary key default gen_random_uuid(),
  email text not null check (length(email) between 3 and 254 and email = lower(email)),
  query text not null check (length(query) between 2 and 1000),
  token uuid not null unique default gen_random_uuid(),
  seen text[] not null default '{}',
  confirmed_at timestamptz,
  emailed_at timestamptz,
  created_at timestamptz not null default now(),
  unique (email, query)
);

alter table public.threat_follows enable row level security;
-- No policies on purpose: service-role only.
