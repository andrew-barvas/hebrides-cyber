-- Migration 213: a price for a requested test (src/lib/engagementQuotes.ts).
--
--   engagement_quotes
--       what we'd test, how long it takes, the price and the last day to accept.
--       A quote is never edited: a changed one replaces it, so what the customer
--       accepted stays as they saw it. Accepting one books an ordinary `booked`
--       engagement. It authorises, schedules and charges for nothing.
--
-- Service-role only in both directions, as 114. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_quotes (
  id uuid primary key default gen_random_uuid(),
  request_id uuid not null references public.engagement_requests (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  status text not null default 'sent' check (status in ('sent', 'accepted', 'declined', 'withdrawn')),
  reference text not null check (length(reference) between 1 and 200),
  scan_profile text not null check (scan_profile in ('safe', 'exposure', 'offensive')),
  systems text[] not null check (cardinality(systems) between 1 and 50),
  includes text not null check (length(includes) between 1 and 2000),
  days numeric(4, 1) not null check (days between 0.5 and 100),
  price_pence integer not null check (price_pence between 100 and 100000000),
  vat text not null check (vat in ('none', 'extra', 'included')),
  valid_until date not null,
  sent_at timestamptz not null default now(),
  -- No link to auth.users, as engagements.created_by, which this becomes: it has
  -- to outlast the admin's account, or the quote could no longer be accepted.
  sent_by uuid not null,
  answered_at timestamptz,
  answered_by uuid references auth.users (id) on delete set null,
  accepted_name text check (length(accepted_name) between 1 and 200),
  decline_reason text not null default '' check (length(decline_reason) <= 1000),
  -- An accepted quote says who accepted it and when.
  check (status <> 'accepted' or (accepted_name is not null and answered_at is not null))
);

-- One quote waiting for an answer at a time.
create unique index if not exists engagement_quotes_one_sent_idx on public.engagement_quotes (request_id) where status = 'sent';
create index if not exists engagement_quotes_request_idx on public.engagement_quotes (request_id, sent_at desc);
create index if not exists engagement_quotes_owner_idx on public.engagement_quotes (owner);
create index if not exists engagement_quotes_accepted_idx on public.engagement_quotes (answered_at desc) where status = 'accepted';

alter table public.engagement_quotes enable row level security;
