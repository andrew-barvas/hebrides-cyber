-- Migration 145: monitored sites that are paused because the plan covers fewer
-- than the account has (src/lib/siteLimits.ts).
--
-- Nothing is deleted when a plan gets smaller. A paused site keeps its settings,
-- reports and findings, and starts again when the plan has room.
--
-- Customers can update their own rows (026), so without the trigger one could
-- clear paused_at and be scanned beyond the plan. For them it always keeps the
-- value it had. The server decides, through the service role.
--
-- pause_told_at is when they were emailed about it, so a failed email is sent
-- again by the next hourly run and a sent one isn't.
--
-- The limit on adding a site (018, 119) still counts paused ones, so a full
-- account can't add another by having one paused.
--
-- Idempotent: safe to re-run.

alter table public.monitored_targets add column if not exists paused_at timestamptz;
alter table public.monitored_targets add column if not exists pause_told_at timestamptz;

create or replace function public.monitored_targets_keep_paused()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if current_user in ('authenticated', 'anon') then
    if tg_op = 'INSERT' then
      new.paused_at := null;
      new.pause_told_at := null;
    else
      new.paused_at := old.paused_at;
      new.pause_told_at := old.pause_told_at;
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists monitored_targets_keep_paused on public.monitored_targets;
create trigger monitored_targets_keep_paused
  before insert or update on public.monitored_targets
  for each row execute function public.monitored_targets_keep_paused();
