-- Migration 106: the engagement report (docs/superpowers/specs/
-- 2026-12-18-engagement-report-design.md).
--
-- At the end of an Exploit engagement an analyst (an admin, for now) drafts
-- the report from the findings on the engagement's in-scope hosts during its
-- window, sets each finding's validation outcome, evidence, impact, fix and
-- retest status, and publishes it; the customer reads it on their engagement
-- page, downloads the PDF and confirms they've read it
-- (src/lib/engagementReports.ts).
--
--   engagement_reports        one per engagement: status and the executive
--                             summary
--   engagement_report_items   the findings it covers, in priority order. The
--                             draft copies each finding's evidence, fix and
--                             ATT&CK references, so a published report does
--                             not change when later scans run.
--
-- status: draft → published → acknowledged, as lookout_reports (075).
-- "acknowledged" means the customer clicked "I've read this report"; it is not
-- acceptance of any risk.
--
-- Service-role only in both directions: admins write through
-- /api/admin/engagement-reports, owners read published reports through
-- /api/engagements/<id>/report, which check ownership. RLS on, no policies.
--
-- Idempotent — safe to re-run.

create table if not exists public.engagement_reports (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null unique references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  status text not null default 'draft' check (status in ('draft', 'published', 'acknowledged')),
  summary text not null default '' check (length(summary) <= 20000),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  published_at timestamptz,
  acknowledged_at timestamptz,
  acknowledged_by uuid references auth.users (id) on delete set null
);

create index if not exists engagement_reports_owner_idx on public.engagement_reports (owner, created_at desc);

create table if not exists public.engagement_report_items (
  id uuid primary key default gen_random_uuid(),
  report_id uuid not null references public.engagement_reports (id) on delete cascade,
  host text not null,
  check_id text not null,
  severity text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  title text not null,
  included boolean not null default true,
  priority integer not null check (priority >= 1),
  outcome text not null default 'not_tested' check (outcome in ('confirmed', 'not_confirmed', 'not_tested', 'false_positive')),
  exploitability_band text,
  evidence text not null default '' check (length(evidence) <= 4000),
  business_impact text not null default '' check (length(business_impact) <= 2000),
  remediation text not null default '' check (length(remediation) <= 6000),
  analyst_note text not null default '' check (length(analyst_note) <= 5000),
  attack_refs jsonb not null default '[]'::jsonb,
  retest_status text not null default 'not_retested' check (retest_status in ('not_retested', 'fixed', 'still_present')),
  retested_at timestamptz,
  scan_id uuid references public.scans (id) on delete set null,
  found_at timestamptz,
  unique (report_id, host, check_id)
);

create index if not exists engagement_report_items_report_idx on public.engagement_report_items (report_id, priority);

alter table public.engagement_reports enable row level security;
alter table public.engagement_report_items enable row level security;

-- No policies on purpose: service-role only.
