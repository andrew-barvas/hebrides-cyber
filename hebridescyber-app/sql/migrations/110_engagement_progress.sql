-- Migration 110: what happens during an engagement (docs/ARCHITECTURE-NOTES.md,
-- "Engagement progress"). Three things a customer paying for a security test
-- should be able to see before the final report:
--
--   engagement_coverage   which areas of the OWASP testing guide are done, under
--                         way, or don't apply (src/lib/engagementCoverage.ts).
--                         A finished test can't be reported with one unaccounted for.
--   engagement_findings   what the analyst has confirmed so far, from a scan or
--                         entered by hand. A draft is never shown to the customer.
--   engagement_activity   what was run, when and against which system, so the
--                         customer can check whether their own monitoring noticed
--                         (the defence check, src/lib/engagementDefence.ts).
--
-- Service-role only in both directions, as 106: admins write through
-- /api/admin/engagement-*, owners read (and answer the defence check) through
-- /api/engagements/<id>/progress and /activity, which check ownership and leave
-- out drafts and anything not yet shared. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_coverage (
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  area text not null check (area ~ '^[A-Z]{4}$'),
  status text not null default 'not_started' check (status in ('not_started', 'in_progress', 'done', 'not_applicable')),
  note text not null default '' check (length(note) <= 1000),
  updated_by uuid references auth.users (id) on delete set null,
  updated_at timestamptz not null default now(),
  primary key (engagement_id, area)
);

create table if not exists public.engagement_findings (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  source text not null check (source in ('scan', 'manual')),
  host text not null,
  check_id text not null,                        -- the scanner's, or manual:<8 hex>
  area text check (area is null or area ~ '^[A-Z]{4}$'),
  severity text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  cvss_vector text check (cvss_vector is null or length(cvss_vector) <= 120),
  title text not null check (length(title) between 1 and 300),
  evidence text not null default '' check (length(evidence) <= 4000),
  business_impact text not null default '' check (length(business_impact) <= 2000),
  remediation text not null default '' check (length(remediation) <= 6000),
  attack_refs jsonb not null default '[]'::jsonb,
  status text not null default 'draft' check (status in ('draft', 'confirmed', 'withdrawn')),
  withdrawn_reason text check (withdrawn_reason is null or length(withdrawn_reason) <= 500),
  scan_id uuid references public.scans (id) on delete set null,
  found_at timestamptz not null default now(),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  confirmed_by uuid references auth.users (id) on delete set null,
  confirmed_at timestamptz,
  unique (engagement_id, host, check_id)
);

create index if not exists engagement_findings_owner_idx on public.engagement_findings (owner);

create table if not exists public.engagement_activity (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  host text not null,
  area text check (area is null or area ~ '^[A-Z]{4}$'),
  kind text not null check (kind in ('automated', 'manual')),
  description text not null check (length(description) between 1 and 300),
  source_ip text check (source_ip is null or length(source_ip) <= 45),
  started_at timestamptz not null,
  ended_at timestamptz,
  scan_id uuid references public.scans (id) on delete set null,
  shared_at timestamptz,                         -- null: the customer can't see it yet
  response text check (response is null or response in ('blocked', 'alerted', 'logged', 'not_noticed', 'unsure')),
  noticed_at timestamptz,
  response_note text not null default '' check (length(response_note) <= 2000),
  responded_by uuid references auth.users (id) on delete set null,
  responded_at timestamptz,
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  check (ended_at is null or ended_at >= started_at),
  check (noticed_at is null or noticed_at >= started_at),
  unique (engagement_id, scan_id)                -- importing the same scans twice adds nothing
);

create index if not exists engagement_activity_engagement_idx on public.engagement_activity (engagement_id, started_at);
create index if not exists engagement_activity_owner_idx on public.engagement_activity (owner);

-- The report keeps the analyst's CVSS vector alongside the severity.
alter table public.engagement_report_items add column if not exists cvss_vector text;

alter table public.engagement_coverage enable row level security;
alter table public.engagement_findings enable row level security;
alter table public.engagement_activity enable row level security;

-- No policies on purpose: service-role only.
