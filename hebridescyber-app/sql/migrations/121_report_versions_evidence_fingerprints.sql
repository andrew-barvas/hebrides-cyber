-- Migration 121: showing afterwards what an engagement report and its evidence said.
--
--   engagement_report_versions
--       the exact JSON of each published report (src/lib/engagementReportVersions.ts)
--       and its SHA-256. A correction adds the next version; an earlier one never
--       changes. The content goes with the engagement's evidence on its date
--       (migration 113). The version, its date and its fingerprint stay, so a
--       copy someone kept can still be checked.
--   engagement_findings.evidence_sha256 / evidence_shown_sha256 / evidence_changed_at
--       the fingerprint of the evidence as it is now, as it was when the finding
--       was first shown to the customer, and when it was last changed after that.
--       A trigger keeps all three, so an edit made straight in the database shows
--       too. evidence_deleted_at marks a deletion on the evidence date, which
--       keeps the fingerprint and doesn't count as a change.
--
-- Service-role only in both directions, as 106. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_report_versions (
  id uuid primary key default gen_random_uuid(),
  report_id uuid not null references public.engagement_reports (id) on delete cascade,
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  version integer not null check (version >= 1),
  content text,
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  published_at timestamptz not null,
  created_by uuid references auth.users (id) on delete set null,
  content_deleted_at timestamptz,
  unique (report_id, version),
  check ((content is null) = (content_deleted_at is not null))
);

create index if not exists engagement_report_versions_engagement_idx on public.engagement_report_versions (engagement_id);

create or replace function public.keep_report_version()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
begin
  if new.report_id <> old.report_id or new.version <> old.version or new.sha256 <> old.sha256 or new.published_at <> old.published_at
     or (new.content is not null and new.content is distinct from old.content) then
    raise exception 'a published report version cannot be changed';
  end if;
  return new;
end;
$$;

drop trigger if exists engagement_report_versions_keep on public.engagement_report_versions;
create trigger engagement_report_versions_keep before update on public.engagement_report_versions
  for each row execute function public.keep_report_version();

alter table public.engagement_report_versions enable row level security;
-- No policies on purpose: service-role only.

alter table public.engagement_findings add column if not exists evidence_sha256 text;
alter table public.engagement_findings add column if not exists evidence_shown_sha256 text;
alter table public.engagement_findings add column if not exists evidence_changed_at timestamptz;
alter table public.engagement_findings add column if not exists evidence_deleted_at timestamptz;

create or replace function public.fingerprint_evidence()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
declare
  now_sha text := case when new.evidence = '' then null else encode(sha256(convert_to(new.evidence, 'UTF8')), 'hex') end;
begin
  if tg_op = 'INSERT' then
    new.evidence_sha256 := now_sha;
    new.evidence_shown_sha256 := case when new.status = 'draft' then null else now_sha end;
    new.evidence_changed_at := null;
    return new;
  end if;
  new.evidence_shown_sha256 := old.evidence_shown_sha256;
  new.evidence_changed_at := old.evidence_changed_at;
  if new.evidence = '' and new.evidence_deleted_at is not null then
    new.evidence_sha256 := old.evidence_sha256;
    return new;
  end if;
  new.evidence_sha256 := now_sha;
  if old.status = 'draft' then
    if new.status <> 'draft' then
      new.evidence_shown_sha256 := now_sha;
    end if;
  elsif new.evidence is distinct from old.evidence then
    -- Shown before this migration: what it said until now is the earliest we have.
    new.evidence_shown_sha256 := coalesce(old.evidence_shown_sha256, old.evidence_sha256);
    new.evidence_changed_at := now();
  end if;
  return new;
end;
$$;

-- What was already there, before the trigger watches it.
do $$
begin
  if not exists (select 1 from pg_trigger where tgname = 'engagement_findings_fingerprint') then
    update public.engagement_findings
    set evidence_sha256 = encode(sha256(convert_to(evidence, 'UTF8')), 'hex'),
        evidence_shown_sha256 = case when status = 'draft' then null else encode(sha256(convert_to(evidence, 'UTF8')), 'hex') end
    where evidence <> '' and evidence_sha256 is null;
  end if;
end $$;

drop trigger if exists engagement_findings_fingerprint on public.engagement_findings;
create trigger engagement_findings_fingerprint before insert or update on public.engagement_findings
  for each row execute function public.fingerprint_evidence();
