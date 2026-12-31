-- Migration 196: two more answers to "is it fixed?", and a date for a retest.
--
--   partly_fixed      better than it was, but the flaw is still there
--   could_not_retest  nobody could look: the system was down, or the way in had
--                     gone. It says nothing about the flaw
-- Neither one counts as fixed anywhere. Only `fixed` does.
--
--   engagement_retests.planned_for   when we plan to test again, so the customer
--                                    knows. It never goes past authorised_until,
--                                    and gives no permission of its own.
--
-- Idempotent: safe to re-run.

alter table public.engagement_retest_items drop constraint if exists engagement_retest_items_result_check;
alter table public.engagement_retest_items add constraint engagement_retest_items_result_check
  check (result in ('fixed', 'partly_fixed', 'still_present', 'could_not_retest'));

alter table public.engagement_report_items drop constraint if exists engagement_report_items_retest_status_check;
alter table public.engagement_report_items add constraint engagement_report_items_retest_status_check
  check (retest_status in ('not_retested', 'fixed', 'partly_fixed', 'still_present', 'could_not_retest'));

alter table public.engagement_retests add column if not exists planned_for timestamptz;
alter table public.engagement_retests drop constraint if exists engagement_retests_planned_check;
alter table public.engagement_retests add constraint engagement_retests_planned_check
  check (planned_for is null or planned_for <= authorised_until);

-- As 112, but "couldn't be tested again" never replaces what an earlier retest saw:
-- the report keeps the last real answer, and its date.
create or replace function public.record_engagement_retest(p_retest_id uuid, p_from text, p_results jsonb, p_by uuid, p_tested_at timestamptz, p_answer text)
returns boolean
language plpgsql
set search_path = public
as $$
declare
  v_status text;
begin
  select status into v_status from engagement_retests where id = p_retest_id for update;
  if v_status is distinct from p_from then
    return false;
  end if;
  update engagement_retest_items i set result = r.result, note = r.note
    from jsonb_to_recordset(p_results) as r (item_id uuid, result text, note text)
    where i.retest_id = p_retest_id and i.item_id = r.item_id;
  -- A finding left without a result fails here (not null), which undoes it all.
  update engagement_report_items i
    set retest_status = case when r.result = 'could_not_retest' then coalesce(e.result, r.result) else r.result end,
        retested_at = case when r.result = 'could_not_retest' then coalesce(e.tested_at, p_tested_at) else p_tested_at end
    from engagement_retest_items r
    left join lateral (
      select p.result, t.tested_at
      from engagement_retest_items p
      join engagement_retests t on t.id = p.retest_id
      where p.item_id = r.item_id and p.retest_id <> p_retest_id and t.status = 'done' and p.result <> 'could_not_retest'
      order by t.requested_at desc
      limit 1
    ) e on true
    where r.retest_id = p_retest_id and i.id = r.item_id;
  update engagement_retests set status = 'done', tested_at = p_tested_at, answer = p_answer, answered_by = p_by, answered_at = now()
    where id = p_retest_id;
  return true;
end;
$$;

revoke all on function public.record_engagement_retest(uuid, text, jsonb, uuid, timestamptz, text) from public;
revoke all on function public.record_engagement_retest(uuid, text, jsonb, uuid, timestamptz, text) from anon, authenticated;
grant execute on function public.record_engagement_retest(uuid, text, jsonb, uuid, timestamptz, text) to service_role;
