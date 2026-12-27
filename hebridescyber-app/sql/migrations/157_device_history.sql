-- Migration 157: what each device's reports said, day by day (AG-14).
--
-- agent_devices holds only the latest answer, and agent_inventories the last
-- ten reports, so nothing could show whether patching is getting better.
--
--   agent_device_days     one row per device per day: its status against the
--                         14-day rule and two counts. No software names, no
--                         hostname. A trigger writes it whenever a report or
--                         the matching job updates the device, so no route can
--                         forget to. The last answer of the day stands.
--   agent_device_history  the account's devices counted by status for each day.
--                         An answer lasts seven days (STALE_AFTER_DAYS in
--                         patchRule.ts); after that the device has no recent
--                         evidence, whatever it last said.
--
-- Service-role only. Rows go with the device or the account, and after 13
-- months (cleanup-retention.ts). Idempotent.

create table if not exists public.agent_device_days (
  device_id uuid not null references public.agent_devices (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  -- UTC day of the report the answer is about.
  day date not null,
  status text not null check (status in ('passes', 'at_risk', 'fails', 'unknown')),
  overdue integer not null default 0 check (overdue >= 0),
  due_soon integer not null default 0 check (due_soon >= 0),
  -- When we began keeping this row: a day before the first one wasn't recorded.
  recorded_at timestamptz not null default now(),
  primary key (device_id, day)
);
create index if not exists agent_device_days_owner_idx on public.agent_device_days (owner, day);
alter table public.agent_device_days enable row level security;
-- No policies on purpose: service-role only.

create or replace function public.record_agent_device_day()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  insert into public.agent_device_days (device_id, owner, day, status, overdue, due_soon)
  values (
    new.id, new.owner, (new.last_seen_at at time zone 'utc')::date, new.patch_status,
    case when jsonb_typeof(new.evaluation -> 'overdue') = 'array' then jsonb_array_length(new.evaluation -> 'overdue') else 0 end,
    case when jsonb_typeof(new.evaluation -> 'dueSoon') = 'array' then jsonb_array_length(new.evaluation -> 'dueSoon') else 0 end
  )
  on conflict (device_id, day) do update
    set status = excluded.status, overdue = excluded.overdue, due_soon = excluded.due_soon;
  return null;
end;
$$;

drop trigger if exists agent_devices_record_day on public.agent_devices;
create trigger agent_devices_record_day
  after insert or update of last_seen_at, patch_status, evaluation on public.agent_devices
  for each row
  when (new.last_seen_at is not null and new.patch_status <> 'never_reported')
  execute function public.record_agent_device_day();

-- Start from what each device last said.
insert into public.agent_device_days (device_id, owner, day, status, overdue, due_soon)
select id, owner, (last_seen_at at time zone 'utc')::date, patch_status,
  case when jsonb_typeof(evaluation -> 'overdue') = 'array' then jsonb_array_length(evaluation -> 'overdue') else 0 end,
  case when jsonb_typeof(evaluation -> 'dueSoon') = 'array' then jsonb_array_length(evaluation -> 'dueSoon') else 0 end
from public.agent_devices
where last_seen_at is not null and patch_status <> 'never_reported'
on conflict (device_id, day) do nothing;

create or replace function public.agent_device_history(p_owner uuid, p_from date, p_to date)
returns table (day date, passes bigint, at_risk bigint, fails bigint, no_evidence bigint, overdue bigint)
language sql
stable
set search_path = public, pg_temp
as $$
  select
    d.day,
    count(*) filter (where s.status = 'passes'),
    count(*) filter (where s.status = 'at_risk'),
    count(*) filter (where s.status = 'fails'),
    count(*) filter (where s.status is null or s.status = 'unknown'),
    coalesce(sum(s.overdue), 0)
  from (
    select g::date as day
    from generate_series(
      -- Never earlier than the day we began keeping this account's history,
      -- and no days at all while there is none.
      greatest(p_from, coalesce((select min((r.recorded_at at time zone 'utc')::date) from public.agent_device_days r where r.owner = p_owner), p_to + 1))::timestamp,
      p_to::timestamp, interval '1 day') g
  ) d
  join public.agent_devices a
    on a.owner = p_owner
   and (a.created_at at time zone 'utc')::date <= d.day
   and (a.revoked_at is null or (a.revoked_at at time zone 'utc')::date > d.day)
  left join lateral (
    select h.status, h.overdue
    from public.agent_device_days h
    where h.device_id = a.id and h.day <= d.day and h.day >= d.day - 7
    order by h.day desc
    limit 1
  ) s on true
  group by d.day
  order by d.day;
$$;

revoke all on function public.record_agent_device_day() from public, anon, authenticated;
revoke all on function public.agent_device_history(uuid, date, date) from public, anon, authenticated;
grant execute on function public.agent_device_history(uuid, date, date) to service_role;
