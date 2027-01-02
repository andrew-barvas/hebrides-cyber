-- Migration 217: what we added to a customer's systems during a test, and what
-- became of it (src/lib/engagementLeftovers.ts, docs/ARCHITECTURE-NOTES.md
-- "What a test added to a system").
--
--   engagement_leftovers
--       one row for each thing added: a test account, an uploaded file, an order.
--       'there' until we have removed it or asked the customer to. Nothing here
--       touches the customer's system: it records what a person did.
--
--   engagement_reports.left_behind
--       the list as it stood when the report was published. Null for a report
--       published before this, or with nothing on the list.
--
-- Service role only: the routes decide who may read or change it. Idempotent.

create table if not exists public.engagement_leftovers (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null check (length(host) between 1 and 253),
  kind text not null check (kind in ('account', 'file', 'data', 'setting', 'other')),
  what text not null check (length(what) between 1 and 300),
  how_to_remove text not null default '' check (length(how_to_remove) <= 1000),
  status text not null default 'there' check (status in ('there', 'asked', 'removed', 'customer_removed')),
  status_at timestamptz not null default now(),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  -- The customer can't be asked to remove something without being told how.
  constraint engagement_leftovers_asked_check check (status <> 'asked' or how_to_remove <> '')
);
create index if not exists engagement_leftovers_engagement_idx on public.engagement_leftovers (engagement_id);
create index if not exists engagement_leftovers_owner_idx on public.engagement_leftovers (owner);
alter table public.engagement_leftovers enable row level security;
-- No policies on purpose: service-role only.

alter table public.engagement_reports add column if not exists left_behind jsonb;
