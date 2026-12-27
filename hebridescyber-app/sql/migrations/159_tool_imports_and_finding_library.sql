-- Migration 159: results brought in from a tester's own tools, and a library of
-- finding wording to reuse (docs/ARCHITECTURE-NOTES.md, "Engagement progress").
--
--   engagement_findings.source   also 'import', with check_id
--                                import:<tool>:<the tool's own id>, so bringing in
--                                the same file twice adds nothing.
--   finding_library              titles, advice and scores with nothing about any
--                                customer: no evidence, no system, and no link to
--                                the engagement the wording came from.
--
-- Service-role only: admins read and write through /api/admin/finding-library.
-- RLS on, no policies.
--
-- Idempotent: safe to re-run.

alter table public.engagement_findings drop constraint if exists engagement_findings_source_check;
alter table public.engagement_findings add constraint engagement_findings_source_check check (source in ('scan', 'manual', 'import'));

create table if not exists public.finding_library (
  id uuid primary key default gen_random_uuid(),
  title text not null check (length(title) between 1 and 300),
  severity text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  area text check (area is null or area ~ '^[A-Z]{4}$'),
  cvss_vector text check (cvss_vector is null or length(cvss_vector) <= 120),
  business_impact text not null default '' check (length(business_impact) <= 2000),
  remediation text not null default '' check (length(remediation) <= 6000),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create unique index if not exists finding_library_title_idx on public.finding_library (lower(title));

alter table public.finding_library enable row level security;

-- No policies on purpose: service-role only.
