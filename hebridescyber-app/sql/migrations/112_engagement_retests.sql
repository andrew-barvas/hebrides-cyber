-- Migration 112: retests and testing letters, for after an Exploit engagement's
-- report is published (src/lib/engagementRetests.ts, engagementLetters.ts).
--
--   engagements.retests_included / retest_days
--       how many retests come with the engagement, and for how many days after
--       the report is published they can be asked for. Set per engagement by an
--       admin, because the contract decides it.
--   engagement_retests
--       the customer asks for chosen findings to be checked again. Asking is
--       also their permission to test those systems again until
--       authorised_until (at most 30 days, as an offensive authorisation), so
--       who gave it, and the words they agreed to, are kept. At most one is open
--       at a time, which also stops two requests both taking the last one left.
--   engagement_retest_items
--       the findings in it, each with its result and the analyst's note. The
--       result is also copied to engagement_report_items, even once the report
--       is acknowledged: a retest is the one thing that may still change it.
--       item_id has no "on delete" on purpose: a report with retests can't have
--       its items replaced, while deleting the engagement still removes it all.
--   engagement_letters
--       a letter the customer can show others: that a test took place, when, on
--       what, and how it ended. `details` is a snapshot, so a letter never
--       changes after it is issued. `code` is stored as it is, not hashed: it
--       opens only what the letter already says, and the PDF must print it again.
--
-- Service-role only in both directions, as 106 and 111. RLS on, no policies.
--
-- Idempotent — safe to re-run.

alter table public.engagements add column if not exists retests_included integer not null default 2;
alter table public.engagements add column if not exists retest_days integer not null default 60;
alter table public.engagements drop constraint if exists engagements_retest_terms_check;
alter table public.engagements add constraint engagements_retest_terms_check check (retests_included between 0 and 20 and retest_days between 1 and 365);

create table if not exists public.engagement_retests (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  status text not null default 'requested' check (status in ('requested', 'done', 'declined', 'cancelled')),
  customer_note text not null default '' check (length(customer_note) <= 2000),
  authorised_by_name text not null check (length(authorised_by_name) between 1 and 200),
  authorised_by_role text not null check (length(authorised_by_role) between 1 and 200),
  authorised_text text not null check (length(authorised_text) <= 2000),
  authorised_until timestamptz not null,
  requested_by uuid references auth.users (id) on delete set null,
  requested_at timestamptz not null default now(),
  tested_at timestamptz,
  answer text not null default '' check (length(answer) <= 2000),
  answered_by uuid references auth.users (id) on delete set null,
  answered_at timestamptz,
  check (authorised_until <= requested_at + interval '31 days')
);

create unique index if not exists engagement_retests_one_open_idx on public.engagement_retests (engagement_id) where status = 'requested';
create index if not exists engagement_retests_engagement_idx on public.engagement_retests (engagement_id, requested_at desc);

create table if not exists public.engagement_retest_items (
  retest_id uuid not null references public.engagement_retests (id) on delete cascade,
  item_id uuid not null references public.engagement_report_items (id),
  result text check (result in ('fixed', 'still_present')),
  note text not null default '' check (length(note) <= 4000),
  primary key (retest_id, item_id)
);

create index if not exists engagement_retest_items_item_idx on public.engagement_retest_items (item_id);

create table if not exists public.engagement_letters (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  code text not null unique check (code ~ '^[0-9A-Z]{5}(-[0-9A-Z]{5}){3}$'),
  details jsonb not null,
  issued_by uuid references auth.users (id) on delete set null,
  issued_at timestamptz not null default now(),
  withdrawn_at timestamptz,
  withdrawn_by uuid references auth.users (id) on delete set null
);

create index if not exists engagement_letters_engagement_idx on public.engagement_letters (engagement_id, issued_at desc);

alter table public.engagement_retests enable row level security;
alter table public.engagement_retest_items enable row level security;
alter table public.engagement_letters enable row level security;

-- No policies on purpose: service-role only.
