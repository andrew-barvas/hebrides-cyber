-- Migration 195: how many people use the dashboard on a phone (MB-09), and
-- each site's newest scan up to a day.
--
--   phone_use_weeks         totals counted each Monday for the seven days before:
--                           people, how many used a phone, how many we couldn't
--                           tell, and how many have alerts on a phone. No name,
--                           account or browser is kept.
--   count_phone_use()       makes today's row from the sign-ins Supabase already
--                           holds. Someone who has signed out isn't counted. Our
--                           own admin accounts are left out.
--   latest_scans_until()    one account's newest finished scan of every address,
--                           up to the end of a day (UTC). Lookout reports looked
--                           through the newest 200 scans instead, and missed sites.
--
-- Only the service role can read or call any of it. Idempotent: safe to re-run.
create table if not exists public.phone_use_weeks (
  counted_on date primary key,
  people integer not null check (people >= 0),
  on_phone integer not null check (on_phone >= 0),
  not_known integer not null check (not_known >= 0),
  phone_alerts integer not null check (phone_alerts >= 0)
);
alter table public.phone_use_weeks enable row level security;
-- No policies on purpose: service role only.
revoke all on public.phone_use_weeks from public, anon, authenticated;
grant all on public.phone_use_weeks to service_role;

-- Android tablets leave "Mobile" out of the browser's name, so they aren't phones.
create or replace function public.count_phone_use()
returns void
language sql
volatile
security definer
set search_path = ''
as $$
  with person as (
    select
      s.user_id,
      bool_or(coalesce(s.user_agent, '') ~ '(iPhone|iPod|Android.*Mobile)') as phone,
      bool_or(coalesce(s.user_agent, '') ~ '(iPhone|iPod|iPad|Android|Windows|Macintosh|CrOS|Linux)') as known
    from auth.sessions s
    join public.users u on u.id = s.user_id and not u.is_admin
    where greatest(s.created_at, s.refreshed_at at time zone 'utc') > now() - interval '7 days'
    group by s.user_id
  )
  insert into public.phone_use_weeks as w (counted_on, people, on_phone, not_known, phone_alerts)
  select
    (now() at time zone 'utc')::date,
    count(*),
    count(*) filter (where phone),
    count(*) filter (where not known),
    (select count(distinct d.owner) from public.push_devices d
     join public.users u on u.id = d.owner and not u.is_admin
     where d.device ~ '(iPhone|Android)')
  from person
  on conflict (counted_on) do update set
    people = excluded.people, on_phone = excluded.on_phone, not_known = excluded.not_known, phone_alerts = excluded.phone_alerts;
$$;

create or replace function public.latest_scans_until(p_owner uuid, p_until date)
returns table (id uuid, target_url text, created_at timestamptz)
language sql
stable
set search_path = ''
as $$
  select distinct on (s.target_url) s.id, s.target_url, s.created_at
  from public.scans s
  where s.owner = p_owner and s.status = 'completed'
    and s.created_at < ((p_until + 1)::timestamp at time zone 'utc')
  order by s.target_url, s.created_at desc, s.id desc;
$$;

revoke all on function public.count_phone_use() from public, anon, authenticated;
revoke all on function public.latest_scans_until(uuid, date) from public, anon, authenticated;
grant execute on function public.count_phone_use() to service_role;
grant execute on function public.latest_scans_until(uuid, date) to service_role;
