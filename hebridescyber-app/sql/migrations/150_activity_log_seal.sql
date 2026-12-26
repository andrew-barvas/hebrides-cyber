-- 150_activity_log_seal.sql
--
-- PL-33: an activity log entry can't be changed without it showing.
--
--   1. Every entry gets a fingerprint (SHA-256 of all its fields and a random
--      salt) as it is written.
--   2. The database refuses to edit an entry, or to delete one before its 12
--      months are up (AUDIT_LOG_RETENTION_DAYS in src/lib/auditRetention.ts).
--   3. seal_audit_log() seals each finished day: how many entries, and one
--      fingerprint over all of theirs and the day before's seal.
--   4. check_audit_log() works all of it out again and says what differs. Both
--      run each night from src/scripts/cleanup-retention.ts, which prints the
--      newest seal to its log: a copy kept outside this database.
--
-- Erasing a person (099) must still take their details out of old entries. It
-- may, and so may the ON DELETE SET NULL on actor. Such an entry is marked with
-- redacted_at and loses its salt, so nobody can test a guess at what it said
-- against the fingerprint. The check counts it instead of comparing it.
--
-- What this can't do: stop someone with the database owner's password, who can
-- remove the triggers. The seals are there to show that it happened.
--
-- Entries written before this migration are fingerprinted as they stand today.
--
-- Idempotent.

alter table public.audit_logs
  add column if not exists entry_salt uuid,
  add column if not exists entry_hash text,
  add column if not exists redacted_at timestamptz;

create or replace function public.audit_sha256(p_text text)
returns text
language sql
immutable
set search_path = ''
as $$
  select pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(p_text, 'UTF8')), 'hex');
$$;

-- The fields by name, so a column added later doesn't change old fingerprints.
create or replace function public.audit_entry_hash(e public.audit_logs)
returns text
language sql
stable
set search_path = ''
as $$
  select public.audit_sha256(pg_catalog.jsonb_build_array(
    e.id, pg_catalog.to_char(e.created_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
    e.action, e.actor, e.actor_email, e.owner, e.target, e.resource_type, e.resource_id, e.metadata, e.entry_salt)::text);
$$;

drop trigger if exists audit_logs_fingerprint on public.audit_logs;
drop trigger if exists audit_logs_no_edits on public.audit_logs;
drop trigger if exists audit_logs_no_early_deletes on public.audit_logs;

update public.audit_logs set entry_salt = gen_random_uuid() where entry_hash is null;
update public.audit_logs a set entry_hash = public.audit_entry_hash(a) where a.entry_hash is null;

create or replace function public.audit_logs_fingerprint()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.redacted_at := null;
  new.entry_salt := gen_random_uuid();
  new.entry_hash := public.audit_entry_hash(new);
  return new;
end;
$$;

create or replace function public.audit_logs_no_edits()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.id = old.id and new.action = old.action and new.created_at = old.created_at
     and new.resource_type is not distinct from old.resource_type
     and (
       -- Set only inside clear_audit_identity(), below.
       pg_catalog.current_setting('hebrides.erasing', true) = 'on'
       -- The foreign key's own update when the person is deleted, as in 099.
       or (pg_catalog.pg_trigger_depth() > 1 and new.actor is null
           and pg_catalog.to_jsonb(new) - 'actor' = pg_catalog.to_jsonb(old) - 'actor')
     ) then
    new.entry_hash := old.entry_hash;
    new.entry_salt := null;
    new.redacted_at := coalesce(old.redacted_at, pg_catalog.now());
    return new;
  end if;
  raise exception 'audit_logs entries can''t be edited';
end;
$$;

create or replace function public.audit_logs_no_early_deletes()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  -- A day under the 365 the clean-up uses, so the two clocks can't disagree.
  if old.created_at > pg_catalog.now() - interval '364 days' then
    raise exception 'audit_logs entries are kept for 12 months';
  end if;
  return old;
end;
$$;

create trigger audit_logs_fingerprint before insert on public.audit_logs
  for each row execute function public.audit_logs_fingerprint();
create trigger audit_logs_no_edits before update on public.audit_logs
  for each row execute function public.audit_logs_no_edits();
create trigger audit_logs_no_early_deletes before delete on public.audit_logs
  for each row execute function public.audit_logs_no_early_deletes();

-- 099's function, unchanged except for the two set_config() lines, which let
-- this transaction's own update through.
create or replace function public.clear_audit_identity(p_user uuid, p_email text, p_apply boolean default false)
returns integer
language plpgsql
set search_path = ''
as $$
declare
  v_uid text := p_user::text;
  v_email text := nullif(lower(btrim(p_email)), '');
  -- The id or the address as a whole, so ann@ doesn't match joann@.
  v_pattern text := '(?<![0-9a-f-])' || v_uid || '(?![0-9a-f-])';
  v_staff boolean;
  v_count integer;
begin
  if p_user is null then
    raise exception 'p_user is required';
  end if;
  if v_email is not null then
    v_pattern := v_pattern || '|(?<![a-z0-9._%+-])'
      || regexp_replace(v_email, '([.\\+*?\[\]^$(){}|])', '\\\1', 'g')
      || '(?![a-z0-9-]|\.[a-z0-9])';
  end if;
  -- What staff did is about the customer, not about their own account.
  select coalesce(bool_or(u.is_admin), false) into v_staff from public.users u where u.id = p_user;

  if p_apply then
    perform set_config('hebrides.erasing', 'on', true);
  end if;

  with hit as (
    select a.id,
           coalesce(
             (a.owner is null or a.owner = p_user)
             and coalesce(a.metadata ->> 'owner', v_uid) = v_uid
             and (a.owner = p_user
                  or a.metadata ->> 'owner' = v_uid
                  or a.resource_id = v_uid
                  or (a.actor = p_user and not v_staff
                      and not (coalesce(a.resource_type, '') = 'team'
                               and exists (select 1 from public.teams t
                                            where t.id::text = a.resource_id and t.owner_id <> p_user)))),
             false) as own
      from public.audit_logs a
     where a.owner = p_user
        or a.actor = p_user
        or lower(a.actor_email) = v_email
        or concat_ws(' ', a.target, a.resource_id, a.metadata::text) ~* v_pattern
  ), cleared as (
    update public.audit_logs a
       set actor = nullif(a.actor, p_user),
           actor_email = case when a.actor = p_user or lower(a.actor_email) = v_email then null else a.actor_email end,
           owner = nullif(a.owner, p_user),
           target = case when h.own then null else regexp_replace(a.target, v_pattern, '[erased]', 'gi') end,
           resource_id = case when a.resource_type = 'stripe_event' then a.resource_id
                              when h.own then null
                              else regexp_replace(a.resource_id, v_pattern, '[erased]', 'gi') end,
           metadata = case when h.own then null
                           else regexp_replace(a.metadata::text, v_pattern, '[erased]', 'gi')::jsonb end
      from hit h
     where a.id = h.id and p_apply
    returning a.id
  )
  select count(*) into v_count from hit;
  perform set_config('hebrides.erasing', 'off', true);
  return v_count;
end;
$$;

revoke all on function public.clear_audit_identity(uuid, text, boolean) from public;
revoke all on function public.clear_audit_identity(uuid, text, boolean) from anon, authenticated;
grant execute on function public.clear_audit_identity(uuid, text, boolean) to service_role;

-- ---------------------------------------------------------------------------
-- One row a day. Counts and fingerprints only, about every account together.
-- ---------------------------------------------------------------------------
create table if not exists public.audit_log_seals (
  day date primary key,
  entries integer not null check (entries >= 0),
  digest text not null check (digest ~ '^[0-9a-f]{64}$'),
  seal text not null check (seal ~ '^[0-9a-f]{64}$'),
  sealed_at timestamptz not null default now()
);

-- The newest answer from check_audit_log(), for the activity log page.
create table if not exists public.audit_log_check (
  only_row boolean primary key default true check (only_row),
  checked_at timestamptz not null,
  sealed_through date,
  ok boolean not null
);

alter table public.audit_log_seals enable row level security;
alter table public.audit_log_check enable row level security;
-- No policies on purpose: service role only, like audit_logs.

create or replace function public.audit_log_seals_fixed()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'audit_log_seals can''t be changed';
end;
$$;

drop trigger if exists audit_log_seals_fixed on public.audit_log_seals;
create trigger audit_log_seals_fixed before update or delete on public.audit_log_seals
  for each row execute function public.audit_log_seals_fixed();

create or replace function public.audit_day_digest(p_day date, out entries integer, out digest text)
language sql
stable
set search_path = ''
as $$
  select count(*)::integer, public.audit_sha256(coalesce(string_agg(a.entry_hash, '' order by a.id), ''))
    from public.audit_logs a
   where a.created_at >= (p_day::timestamp at time zone 'UTC')
     and a.created_at < ((p_day + 1)::timestamp at time zone 'UTC');
$$;

-- Seals every finished UTC day that has no seal yet. Returns how many.
create or replace function public.seal_audit_log()
returns integer
language plpgsql
set search_path = ''
as $$
declare
  v_today date := (pg_catalog.now() at time zone 'UTC')::date;
  v_day date;
  v_previous text;
  v_entries integer;
  v_digest text;
  v_made integer := 0;
begin
  -- Two runs at once would both seal the same day.
  perform pg_catalog.pg_advisory_xact_lock(150150);
  select s.day + 1, s.seal into v_day, v_previous from public.audit_log_seals s order by s.day desc limit 1;
  if v_day is null then
    select (min(a.created_at) at time zone 'UTC')::date into v_day from public.audit_logs a;
  end if;
  while v_day < v_today loop
    select d.entries, d.digest into v_entries, v_digest from public.audit_day_digest(v_day) d;
    v_previous := public.audit_sha256(coalesce(v_previous, '') || '|' || to_char(v_day, 'YYYY-MM-DD') || '|' || v_entries || '|' || v_digest);
    insert into public.audit_log_seals (day, entries, digest, seal) values (v_day, v_entries, v_digest, v_previous);
    v_day := v_day + 1;
    v_made := v_made + 1;
  end loop;
  return v_made;
end;
$$;

-- Works everything out again and saves whether it matched. A problem is one of:
--   entry   an entry's fields no longer match its fingerprint
--   day     a sealed day has entries more, fewer or different
--   chain   a seal doesn't follow from the one before, or a day has none
-- Days are left out once the clean-up may have begun deleting their entries.
create or replace function public.check_audit_log()
returns jsonb
language plpgsql
set search_path = ''
as $$
declare
  v_from date := (pg_catalog.now() at time zone 'UTC')::date - 363;
  v_through date;
  v_seal text;
  v_problems jsonb;
begin
  select s.day, s.seal into v_through, v_seal from public.audit_log_seals s order by s.day desc limit 1;

  with chain as (
    select s.day, s.entries, s.digest, s.seal,
           lag(s.day) over (order by s.day) as before_day,
           lag(s.seal) over (order by s.day) as before_seal
      from public.audit_log_seals s
  ), found as (
    select 'entry' as kind, (a.created_at at time zone 'UTC')::date as day
      from public.audit_logs a
     where a.entry_hash is null
        or (a.redacted_at is null and a.entry_hash <> public.audit_entry_hash(a))
    union
    select 'day', c.day
      from chain c cross join lateral public.audit_day_digest(c.day) d
     where c.day >= v_from and (d.entries <> c.entries or d.digest <> c.digest)
    union
    select 'chain', c.day
      from chain c
     where c.before_day <> c.day - 1
        or c.seal <> public.audit_sha256(coalesce(c.before_seal, '') || '|' || to_char(c.day, 'YYYY-MM-DD') || '|' || c.entries || '|' || c.digest)
  )
  select coalesce(jsonb_agg(jsonb_build_object('kind', f.kind, 'day', f.day) order by f.day, f.kind), '[]'::jsonb) into v_problems from found f;

  insert into public.audit_log_check (only_row, checked_at, sealed_through, ok)
  values (true, pg_catalog.now(), v_through, v_problems = '[]'::jsonb)
  on conflict (only_row) do update set checked_at = excluded.checked_at, sealed_through = excluded.sealed_through, ok = excluded.ok;

  return jsonb_build_object('sealed_through', v_through, 'seal', v_seal, 'problems', v_problems);
end;
$$;

do $$
declare
  f text;
begin
  foreach f in array array['audit_sha256(text)', 'audit_entry_hash(public.audit_logs)', 'audit_day_digest(date)', 'seal_audit_log()', 'check_audit_log()'] loop
    execute format('revoke all on function public.%s from public, anon, authenticated', f);
    execute format('grant execute on function public.%s to service_role', f);
  end loop;
end $$;
