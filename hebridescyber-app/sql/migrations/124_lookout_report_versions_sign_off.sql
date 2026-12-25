-- Migration 124: Lookout reports stay as they were sent, and a second person can
-- be asked to check any report before it goes out.
--
--   lookout_report_versions
--       everything the customer's page and PDF show for a published report
--       (src/lib/lookoutReportVersions.ts), and its SHA-256. A correction adds the
--       next version; an earlier one never changes (the trigger function is
--       migration 121's). It goes with the report when the account is deleted.
--   lookout_reports.last_edited_by, engagement_reports.last_edited_by
--       who last changed the report. With REPORT_SECOND_REVIEWER=true somebody
--       else has to publish it (src/lib/reportSignOff.ts). Null: not recorded.
--   lookout_reports.save_started_at, engagement_reports.save_started_at
--       set while a save is under way, so a half-written report can't be
--       published or confirmed as read (src/lib/reportSave.ts).
--
-- Service-role only in both directions, as 075 and 106. RLS on, no policies.
--
-- Idempotent: safe to re-run.

alter table public.lookout_reports add column if not exists last_edited_by uuid references auth.users (id) on delete set null;
alter table public.engagement_reports add column if not exists last_edited_by uuid references auth.users (id) on delete set null;
alter table public.lookout_reports add column if not exists save_started_at timestamptz;
alter table public.engagement_reports add column if not exists save_started_at timestamptz;

create table if not exists public.lookout_report_versions (
  id uuid primary key default gen_random_uuid(),
  report_id uuid not null references public.lookout_reports (id) on delete cascade,
  customer uuid not null references auth.users (id) on delete cascade,
  version integer not null check (version >= 1),
  content text,
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  published_at timestamptz not null,
  created_by uuid references auth.users (id) on delete set null,
  content_deleted_at timestamptz,
  unique (report_id, version),
  check ((content is null) = (content_deleted_at is not null))
);

create index if not exists lookout_report_versions_customer_idx on public.lookout_report_versions (customer);

drop trigger if exists lookout_report_versions_keep on public.lookout_report_versions;
create trigger lookout_report_versions_keep before update on public.lookout_report_versions
  for each row execute function public.keep_report_version();

alter table public.lookout_report_versions enable row level security;
-- No policies on purpose: service-role only.
