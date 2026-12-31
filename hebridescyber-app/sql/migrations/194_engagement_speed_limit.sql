-- Migration 194: a test can have a speed limit the customer agrees to (EX-34).
--
--   engagements.max_requests_per_second
--       the most requests a second we may send to each system, 1 to 50. Null: no
--       limit was agreed. It is part of the permission the customer signs
--       (src/lib/engagementConsent.ts), and the scan worker keeps to it
--       (src/lib/pace.ts).
--   engagements.speed_checks_not_run
--       the checks our runs left out because they can't be held to the limit, for
--       the report. note_speed_checks_not_run() adds to it.
--   set_engagement_speed_limit()
--       before a test is authorised an admin may set, raise or remove it, like the
--       window. The customer may only bring one in or lower it, then and while the
--       test runs, and so may an admin once it is authorised. So it can never go
--       above what was signed.
--
-- Idempotent: safe to re-run.

alter table public.engagements add column if not exists max_requests_per_second integer;
alter table public.engagements add column if not exists speed_checks_not_run text[] not null default '{}';
alter table public.engagements drop constraint if exists engagements_speed_check;
alter table public.engagements add constraint engagements_speed_check check (max_requests_per_second between 1 and 50);

-- About the test, so its own account may read it.
grant select (max_requests_per_second, speed_checks_not_run) on public.engagements to anon, authenticated;

create or replace function public.set_engagement_speed_limit(p_engagement_id uuid, p_by uuid, p_per_second integer)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_state text;
  v_owner uuid;
  v_was integer;
begin
  select state, owner, max_requests_per_second into v_state, v_owner, v_was from engagements where id = p_engagement_id for update;
  if not found then
    return jsonb_build_object('outcome', 'not_found');
  end if;
  if v_state not in ('booked', 'scoped', 'authorised', 'in_window') then
    return jsonb_build_object('outcome', 'over');
  end if;
  if p_per_second is not distinct from v_was then
    return jsonb_build_object('outcome', 'same', 'was', v_was);
  end if;
  if (v_state in ('authorised', 'in_window') or p_by = v_owner)
     and (p_per_second is null or p_per_second > coalesce(v_was, p_per_second)) then
    return jsonb_build_object('outcome', 'not_lower', 'was', v_was);
  end if;
  -- A change to the details an approver is shown, so it counts as one. After that
  -- they are fixed, and this only ever narrows them.
  if v_state in ('booked', 'scoped') then
    perform begin_engagement_edit(p_engagement_id, p_by);
  end if;
  update engagements set max_requests_per_second = p_per_second where id = p_engagement_id;
  return jsonb_build_object('outcome', 'set', 'was', v_was);
end;
$$;

create or replace function public.note_speed_checks_not_run(p_engagement_id uuid, p_checks text[])
returns void
language sql
set search_path = public
as $$
  update engagements
  set speed_checks_not_run = array(select distinct c from unnest(speed_checks_not_run || p_checks) c order by c)
  where id = p_engagement_id;
$$;

revoke all on function public.note_speed_checks_not_run(uuid, text[]) from public;
revoke all on function public.note_speed_checks_not_run(uuid, text[]) from anon, authenticated;
grant execute on function public.note_speed_checks_not_run(uuid, text[]) to service_role;

revoke all on function public.set_engagement_speed_limit(uuid, uuid, integer) from public;
revoke all on function public.set_engagement_speed_limit(uuid, uuid, integer) from anon, authenticated;
grant execute on function public.set_engagement_speed_limit(uuid, uuid, integer) to service_role;
