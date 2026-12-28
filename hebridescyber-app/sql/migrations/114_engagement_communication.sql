-- Migration 114: asking for an Exploit engagement, and talking during one
-- (src/lib/engagementRequests.ts, engagementMessages.ts, engagementAlerts.ts).
--
--   engagement_requests
--       a customer asking us to test. Separate from `engagements` on purpose: a
--       request can't start, authorise or schedule anything. An admin books it
--       (which makes an ordinary `booked` engagement) or declines it.
--   engagement_messages
--       a private conversation on one engagement.
--   engagement_alerts
--       which events the customer was told about, so none is sent twice, and
--       where each one went.
--   engagements.chat_alerts
--       whether alerts also go to the customer's Slack or Teams. Off unless they
--       turn it on: a "testing has started" post would tip off the team whose
--       response the defence check measures.
--
-- Service-role only in both directions, as 106. RLS on, no policies.
--
-- Idempotent — safe to re-run.

alter table public.engagements add column if not exists chat_alerts boolean not null default false;

create table if not exists public.engagement_requests (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  status text not null default 'open' check (status in ('open', 'booked', 'declined', 'cancelled')),
  organisation text not null check (length(organisation) between 1 and 200),
  systems text[] not null check (cardinality(systems) between 1 and 50),
  goal text not null check (length(goal) between 1 and 2000),
  timing text not null default '' check (length(timing) <= 500),
  answer text not null default '' check (length(answer) <= 1000),
  engagement_id uuid references public.engagements (id) on delete set null,
  created_at timestamptz not null default now(),
  answered_at timestamptz,
  answered_by uuid references auth.users (id) on delete set null
);

create unique index if not exists engagement_requests_one_open_idx on public.engagement_requests (owner) where status = 'open';
create index if not exists engagement_requests_status_idx on public.engagement_requests (status, created_at);
create index if not exists engagement_requests_owner_idx on public.engagement_requests (owner, created_at desc);

create table if not exists public.engagement_messages (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  from_team boolean not null,
  author uuid references auth.users (id) on delete set null,
  body text not null check (length(body) between 1 and 4000),
  created_at timestamptz not null default now(),
  read_at timestamptz
);

create index if not exists engagement_messages_engagement_idx on public.engagement_messages (engagement_id, created_at);

create table if not exists public.engagement_alerts (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  event text not null check (event in ('testing_started', 'stopped', 'critical_finding', 'report_published')),
  subject text not null default '' check (length(subject) <= 200),
  sent_to text[] not null default '{}',
  created_at timestamptz not null default now(),
  unique (engagement_id, event, subject)
);

alter table public.engagement_requests enable row level security;
alter table public.engagement_messages enable row level security;
alter table public.engagement_alerts enable row level security;

-- No policies on purpose: service-role only.
