-- Migration 213: every scanner result gets an answer (src/lib/ruleOut.ts,
-- docs/ARCHITECTURE-NOTES.md, "Engagement progress").
--
--   engagement_findings.status 'ruled_out'
--       looked at and dismissed, before the customer was ever shown it. A finding
--       they have seen is withdrawn instead, with a reason they can read.
--   .rule_out_reason, .rule_out_note    why, and how it was checked. The note is
--       ours, and goes when the evidence does.
--   .rule_out_suggested_by              a tester who suggested it.
--   .rule_out_by, .rule_out_at          the admin who decided, and when it was last
--       moved on. On a draft with no rule_out_by it is still only a suggestion; with
--       one, it is waiting for a second admin.
--   .rule_out_agreed_by                 that second admin, when two are needed.
--   .worst_severity
--       the worst it has ever been marked, kept by a trigger, so lowering a serious
--       one first doesn't get round the second admin.
--   engagement_reports.scanner_results
--       how many results there were and what became of them, as published. Null on
--       every report published before this.
--
-- Evidence on a ruled-out finding has not been shown to the customer, so the
-- fingerprint trigger (121) treats one as it does a draft.
--
-- Service-role only, like the rest of both tables (106, 111).
--
-- Idempotent: safe to re-run.

alter table public.engagement_findings add column if not exists rule_out_reason text;
alter table public.engagement_findings add column if not exists rule_out_note text not null default '';
alter table public.engagement_findings add column if not exists rule_out_suggested_by uuid references auth.users (id) on delete set null;
alter table public.engagement_findings add column if not exists rule_out_by uuid references auth.users (id) on delete set null;
alter table public.engagement_findings add column if not exists rule_out_at timestamptz;
alter table public.engagement_findings add column if not exists rule_out_agreed_by uuid references auth.users (id) on delete set null;
alter table public.engagement_findings add column if not exists worst_severity text;
alter table public.engagement_reports add column if not exists scanner_results jsonb;

alter table public.engagement_findings drop constraint if exists engagement_findings_status_check;
alter table public.engagement_findings add constraint engagement_findings_status_check
  check (status in ('draft', 'confirmed', 'withdrawn', 'ruled_out'));
alter table public.engagement_findings drop constraint if exists engagement_findings_rule_out_check;
alter table public.engagement_findings add constraint engagement_findings_rule_out_check check (
  (rule_out_reason is null or rule_out_reason in ('false_alarm', 'duplicate', 'not_a_problem', 'not_reproduced'))
  and length(rule_out_note) <= 1000
  and (status <> 'ruled_out' or (rule_out_reason is not null and rule_out_at is not null))
);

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
    new.evidence_shown_sha256 := case when new.status in ('draft', 'ruled_out') then null else now_sha end;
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
  if old.status in ('draft', 'ruled_out') then
    if new.status not in ('draft', 'ruled_out') then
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

create or replace function public.keep_worst_severity()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
declare
  ranks constant text[] := array['critical', 'high', 'medium', 'low', 'info'];
  v_before text := case when tg_op = 'UPDATE' then coalesce(old.worst_severity, old.severity) end;
begin
  new.worst_severity := case
    when v_before is not null and array_position(ranks, v_before) < array_position(ranks, new.severity) then v_before
    else new.severity
  end;
  return new;
end;
$$;

drop trigger if exists engagement_findings_worst_severity on public.engagement_findings;
create trigger engagement_findings_worst_severity before insert or update on public.engagement_findings
  for each row execute function public.keep_worst_severity();

-- What is already there starts from what it is marked now: what it was before isn't known.
update public.engagement_findings set worst_severity = severity where worst_severity is null;
