-- Migration 176: an engagement's record can be trusted. What was approved is what
-- was on the page, by someone who didn't write it, under consent to those terms.
--
--   engagements.details_version / details_editors / approved_version
--       the version goes up with every change to the details, scope, contacts or
--       testing windows, and an approval only counts for the version it names.
--       details_editors is everyone who has changed them, not only the last.
--   begin_engagement_edit(), change_engagement_scope(),
--   replace_engagement_contacts(), replace_engagement_windows()
--       each edit in one transaction: lock the engagement, check it can still
--       change, write, and record who. An edit and an approval take turns, so
--       neither can land on top of the other.
--   engagements.coverage_editors, engagement_reports.editors, lookout_reports.editors
--       everyone who has changed a report since it was last published, including
--       the test areas it lists and the screenshots it shows (src/lib/reportSignOff.ts). Triggers keep them, so
--       a new way to edit a report can't forget to.
--   offensive_scan_authorizations.agreed
--       the window, testing times and exclusions the customer was shown when they
--       authorised a system (src/lib/engagementConsent.ts). Null: not recorded.
--   engagement_report_versions
--       a kept version can't be deleted by itself, only with the engagement or
--       the account it belongs to.
--
-- It also stops an account reading our staff's ids, approval columns and re-check
-- plans straight from the database. The pages read these through the API.
--
-- Idempotent: safe to re-run.

alter table public.engagements add column if not exists details_version integer not null default 0;
alter table public.engagements add column if not exists details_editors uuid[] not null default '{}';
alter table public.engagements add column if not exists approved_version integer;
alter table public.engagements add column if not exists coverage_editors uuid[] not null default '{}';
alter table public.engagement_reports add column if not exists editors uuid[] not null default '{}';
alter table public.lookout_reports add column if not exists editors uuid[] not null default '{}';
alter table public.offensive_scan_authorizations add column if not exists agreed jsonb;

-- What is known about work already under way. Anyone who edited in between was
-- never recorded, so only the first and the last can be named.
update public.engagements
  set details_editors = array(select distinct u from unnest(array[created_by, details_changed_by]) as u where u is not null)
  where details_editors = '{}';
update public.engagements e
  set coverage_editors = array(
    select c.updated_by from public.engagement_coverage c where c.engagement_id = e.id and c.updated_by is not null
    union
    select s.created_by from public.engagement_screenshots s where s.engagement_id = e.id and s.created_by is not null
  )
  where e.coverage_editors = '{}';
update public.engagement_reports r
  set editors = array(
    select distinct u from unnest(array[r.created_by, r.last_edited_by] || (select e.coverage_editors from public.engagements e where e.id = r.engagement_id)) as u where u is not null
  )
  where r.editors = '{}' and r.status = 'draft';
update public.lookout_reports r
  set editors = array(select distinct u from unnest(array[r.created_by, r.last_edited_by]) as u where u is not null)
  where r.editors = '{}' and r.status = 'draft';

-- Starts an edit: 'ok' with the engagement locked and the edit recorded, or why
-- not. Only the functions below call it, so the lock lasts until their writes are done.
create or replace function public.begin_engagement_edit(p_engagement_id uuid, p_by uuid)
returns text
language plpgsql
set search_path = public
as $$
declare
  v_state text;
begin
  select state into v_state from engagements where id = p_engagement_id for update;
  if not found then
    return 'not_found';
  end if;
  if v_state not in ('booked', 'scoped') then
    return 'conflict';
  end if;
  update engagements
    set details_version = details_version + 1,
        details_changed_by = p_by,
        details_editors = case when p_by = any (details_editors) then details_editors else details_editors || p_by end
    where id = p_engagement_id;
  return 'ok';
end;
$$;

revoke all on function public.begin_engagement_edit(uuid, uuid) from public;
revoke all on function public.begin_engagement_edit(uuid, uuid) from anon, authenticated;
grant execute on function public.begin_engagement_edit(uuid, uuid) to service_role;

-- Removals first, so a host can be swapped in one request. One active row per
-- host: changing a host's in/out flag replaces its row, so the history stays.
create or replace function public.change_engagement_scope(p_engagement_id uuid, p_by uuid, p_remove text[], p_add jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_outcome text := begin_engagement_edit(p_engagement_id, p_by);
  v_removed text[];
  v_add record;
begin
  if v_outcome <> 'ok' then
    return jsonb_build_object('outcome', v_outcome);
  end if;
  with gone as (
    update engagement_scope_hosts set removed_at = now()
    where engagement_id = p_engagement_id and host = any (p_remove) and removed_at is null
    returning host
  )
  select coalesce(array_agg(host order by host), '{}') into v_removed from gone;

  for v_add in select * from jsonb_to_recordset(p_add) as r (host text, included boolean, trust_group text, asset_id uuid) loop
    update engagement_scope_hosts set removed_at = now()
      where engagement_id = p_engagement_id and host = v_add.host and removed_at is null;
    insert into engagement_scope_hosts (engagement_id, owner, host, included, trust_group, added_by, asset_id)
      select id, owner, v_add.host, v_add.included, v_add.trust_group, p_by, v_add.asset_id from engagements where id = p_engagement_id;
  end loop;
  return jsonb_build_object('outcome', 'ok', 'removed', to_jsonb(v_removed));
end;
$$;

revoke all on function public.change_engagement_scope(uuid, uuid, text[], jsonb) from public;
revoke all on function public.change_engagement_scope(uuid, uuid, text[], jsonb) from anon, authenticated;
grant execute on function public.change_engagement_scope(uuid, uuid, text[], jsonb) to service_role;

-- Replaces the whole list. The old rows are marked removed, never deleted.
create or replace function public.replace_engagement_contacts(p_engagement_id uuid, p_by uuid, p_contacts jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_outcome text := begin_engagement_edit(p_engagement_id, p_by);
  v_rows jsonb;
begin
  if v_outcome <> 'ok' then
    return jsonb_build_object('outcome', v_outcome);
  end if;
  update engagement_contacts set removed_at = now() where engagement_id = p_engagement_id and removed_at is null;
  with added as (
    insert into engagement_contacts (engagement_id, owner, kind, name, role, email, phone, added_by)
      select e.id, e.owner, r.kind, r.name, r.role, r.email, r.phone, p_by
      from engagements e, jsonb_to_recordset(p_contacts) as r (kind text, name text, role text, email text, phone text)
      where e.id = p_engagement_id
    returning id, kind, name, role, email, phone
  )
  select coalesce(jsonb_agg(to_jsonb(added)), '[]') into v_rows from added;
  return jsonb_build_object('outcome', 'ok', 'rows', v_rows);
end;
$$;

revoke all on function public.replace_engagement_contacts(uuid, uuid, jsonb) from public;
revoke all on function public.replace_engagement_contacts(uuid, uuid, jsonb) from anon, authenticated;
grant execute on function public.replace_engagement_contacts(uuid, uuid, jsonb) to service_role;

-- As above, and only while every slot is inside the overall window as it is now:
-- the window may have moved since the API checked.
create or replace function public.replace_engagement_windows(p_engagement_id uuid, p_by uuid, p_windows jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_outcome text;
  v_rows jsonb;
begin
  perform 1 from engagements where id = p_engagement_id for update;
  if exists (
    select 1
    from engagements e, jsonb_to_recordset(p_windows) as r (starts_at timestamptz, ends_at timestamptz)
    where e.id = p_engagement_id and (r.starts_at >= e.window_start and r.ends_at <= e.window_end) is not true
  ) then
    return jsonb_build_object('outcome', 'conflict');
  end if;
  v_outcome := begin_engagement_edit(p_engagement_id, p_by);
  if v_outcome <> 'ok' then
    return jsonb_build_object('outcome', v_outcome);
  end if;
  update engagement_testing_windows set removed_at = now() where engagement_id = p_engagement_id and removed_at is null;
  with added as (
    insert into engagement_testing_windows (engagement_id, owner, starts_at, ends_at, added_by)
      select e.id, e.owner, r.starts_at, r.ends_at, p_by
      from engagements e, jsonb_to_recordset(p_windows) as r (starts_at timestamptz, ends_at timestamptz)
      where e.id = p_engagement_id
    returning id, starts_at, ends_at
  )
  select coalesce(jsonb_agg(to_jsonb(added) order by added.starts_at), '[]') into v_rows from added;
  return jsonb_build_object('outcome', 'ok', 'rows', v_rows);
end;
$$;

revoke all on function public.replace_engagement_windows(uuid, uuid, jsonb) from public;
revoke all on function public.replace_engagement_windows(uuid, uuid, jsonb) from anon, authenticated;
grant execute on function public.replace_engagement_windows(uuid, uuid, jsonb) to service_role;

-- Everyone who has changed a report since it was last published. Every edit sets
-- last_edited_by, even to the same person, and publishing starts the list again.
-- A deleted user being set null is not an edit.
create or replace function public.track_report_editors()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
begin
  if tg_op = 'UPDATE' and old.status = 'draft' and new.status = 'published' then
    new.editors := '{}';
    return new;
  end if;
  if tg_op = 'INSERT' and tg_table_name = 'engagement_reports' then
    -- Test areas recorded before there was a report. Locked, so one being recorded
    -- now is either in the list or finds this report (note_coverage_editor).
    select coverage_editors into new.editors from engagements where id = new.engagement_id for update;
    new.editors := coalesce(new.editors, '{}');
  end if;
  if new.last_edited_by is not null and not (new.last_edited_by = any (new.editors)) then
    new.editors := new.editors || new.last_edited_by;
  end if;
  return new;
end;
$$;

drop trigger if exists engagement_reports_editors on public.engagement_reports;
create trigger engagement_reports_editors before insert or update of last_edited_by, status on public.engagement_reports
  for each row execute function public.track_report_editors();
drop trigger if exists lookout_reports_editors on public.lookout_reports;
create trigger lookout_reports_editors before insert or update of last_edited_by, status on public.lookout_reports
  for each row execute function public.track_report_editors();

-- The report lists what was tested, so changing a test area changes the report.
-- Refused (55000) while the report is being saved or once it is published. The new
-- updated_at means whoever has it open must read it again before publishing.
create or replace function public.note_coverage_editor(p_engagement_id uuid, p_by uuid)
returns void
language plpgsql
set search_path = public
as $$
declare
  v_report record;
begin
  update engagements
    set coverage_editors = case when p_by is null or p_by = any (coverage_editors) then coverage_editors else coverage_editors || p_by end
    where id = p_engagement_id;
  select id, status, save_started_at into v_report from engagement_reports where engagement_id = p_engagement_id for update;
  if not found then
    return;
  end if;
  if v_report.status <> 'draft' or v_report.save_started_at > now() - interval '5 minutes' then
    raise exception 'the report is published or being saved' using errcode = '55000';
  end if;
  update engagement_reports
    set editors = case when p_by is null or p_by = any (editors) then editors else editors || p_by end,
        updated_at = greatest(date_trunc('milliseconds', clock_timestamp()), updated_at + interval '1 millisecond')
    where id = v_report.id;
end;
$$;

revoke all on function public.note_coverage_editor(uuid, uuid) from public;
revoke all on function public.note_coverage_editor(uuid, uuid) from anon, authenticated;
grant execute on function public.note_coverage_editor(uuid, uuid) to service_role;

create or replace function public.track_coverage_editors()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
begin
  -- Saved again as it was, or its editor's account was deleted: nothing was edited.
  if tg_op = 'UPDATE' and new.status = old.status and new.note = old.note then
    return null;
  end if;
  perform note_coverage_editor(new.engagement_id, new.updated_by);
  return null;
end;
$$;

drop trigger if exists engagement_coverage_editors on public.engagement_coverage;
create trigger engagement_coverage_editors after insert or update on public.engagement_coverage
  for each row execute function public.track_coverage_editors();

-- So does a test under an area (168): the report counts them and gives the reasons.
-- Our own note isn't in the report, and is cleared on the evidence's deletion date.
create or replace function public.track_checklist_editors()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
begin
  if tg_op = 'UPDATE' and new.status = old.status and new.reason = old.reason then
    return null;
  end if;
  perform note_coverage_editor(new.engagement_id, new.updated_by);
  return null;
end;
$$;

drop trigger if exists engagement_checklist_editors on public.engagement_checklist;
create trigger engagement_checklist_editors after insert or update on public.engagement_checklist
  for each row execute function public.track_checklist_editors();

-- So does a screenshot (164): the report shows it straight from its table. Only an
-- insert, because a picture is also deleted by itself on the evidence's agreed
-- date, long after publishing. Our own removals call the function first.
create or replace function public.track_screenshot_editors()
returns trigger
language plpgsql
set search_path = pg_catalog, public
as $$
begin
  perform public.note_coverage_editor(new.engagement_id, new.created_by);
  return null;
end;
$$;

drop trigger if exists engagement_screenshots_editors on public.engagement_screenshots;
create trigger engagement_screenshots_editors after insert on public.engagement_screenshots
  for each row execute function public.track_screenshot_editors();

-- Which lists apply is part of the same record.
create or replace function public.set_coverage_lists(p_engagement_id uuid, p_lists text[], p_by uuid)
returns void
language plpgsql
set search_path = public
as $$
begin
  perform note_coverage_editor(p_engagement_id, p_by);
  update engagements set coverage_lists = p_lists where id = p_engagement_id;
end;
$$;

revoke all on function public.set_coverage_lists(uuid, text[], uuid) from public;
revoke all on function public.set_coverage_lists(uuid, text[], uuid) from anon, authenticated;
grant execute on function public.set_coverage_lists(uuid, text[], uuid) to service_role;

-- Deleting an engagement or an account removes the parent row first and then
-- these, so a version whose engagement and owner are both still there is being
-- deleted by itself. Runs as its owner because only that may read auth.users.
create or replace function public.keep_report_version_row()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if exists (select 1 from public.engagements where id = old.engagement_id) and exists (select 1 from auth.users where id = old.owner) then
    raise exception 'a published report version cannot be deleted';
  end if;
  return old;
end;
$$;

revoke all on function public.keep_report_version_row() from public;
revoke all on function public.keep_report_version_row() from anon, authenticated;

drop trigger if exists engagement_report_versions_no_delete on public.engagement_report_versions;
create trigger engagement_report_versions_no_delete before delete on public.engagement_report_versions
  for each row execute function public.keep_report_version_row();

-- An account may still read its own engagements (070, 071, 105), but only what is
-- about the test. A new column stays hidden until it is added here. Left out on
-- purpose: created_by, details_changed_by, details_version, details_editors,
-- approved_by, approved_at, approved_version, coverage_editors, added_by, computed_by.
revoke select on table public.engagements, public.engagement_scope_hosts, public.engagement_contacts, public.engagement_testing_windows, public.exploit_chains from anon, authenticated;
grant select (
  id, owner, reference, state, scan_profile, window_start, window_end, created_at, closed_at, aborted_at, abort_reason, customer_name, expires_at,
  contract_signed_at, contract_signed_by_name, contract_signed_by_role, contract_document_ref,
  roe_document_ref, roe_document_sha256, roe_signed_at, roe_signed_by_name, roe_signed_by_role,
  retests_included, retest_days, testing_started_at, testing_finished_at, evidence_retention_days, evidence_deleted_at, chat_alerts, coverage_lists, previous_engagement_id
) on public.engagements to anon, authenticated;
grant select (id, engagement_id, owner, host, included, trust_group, asset_id, added_at, removed_at, taken_out_at, taken_out_reason) on public.engagement_scope_hosts to anon, authenticated;
grant select (id, engagement_id, owner, kind, name, role, email, phone, added_at, removed_at) on public.engagement_contacts to anon, authenticated;
grant select (id, engagement_id, owner, starts_at, ends_at, added_at, removed_at) on public.engagement_testing_windows to anon, authenticated;
grant select (id, owner, engagement_id, chain_set, chain_count, truncated, model_version, catalogue_version, created_at) on public.exploit_chains to anon, authenticated;

-- A re-check plan is the analyst's tool (/api/admin/exploit-simulations): service-role only.
drop policy if exists "Owners read their own exploit simulations" on public.exploit_simulations;
