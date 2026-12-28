-- Migration 172: testers who may work on one engagement without being an admin
-- (src/lib/engagementStaff.ts, src/lib/engagementTesterAccess.ts).
--
-- One row is one assignment. It counts until ends_at, until removed_at is set, or
-- until the engagement ends, whichever is first. Rows stay after that, so the
-- customer's activity log can go on saying "Testing team" and not a person's
-- address. If the tester's account is erased the row stays without them.
--
-- Service-role only: RLS on, no policies.
--
-- clear_audit_identity() is 151's, unchanged except for the last exists(): what a
-- tester did on an engagement is about the customer, as it is for staff.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_tester_access (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  tester_id uuid references auth.users (id) on delete set null,
  may_open_secrets boolean not null default false,
  assigned_by uuid references auth.users (id) on delete set null,
  assigned_at timestamptz not null default now(),
  ends_at timestamptz not null,
  removed_at timestamptz,
  check (tester_id <> owner)
);

create unique index if not exists engagement_tester_access_live_idx on public.engagement_tester_access (engagement_id, tester_id) where removed_at is null;
create index if not exists engagement_tester_access_tester_idx on public.engagement_tester_access (tester_id);
create index if not exists engagement_tester_access_owner_idx on public.engagement_tester_access (owner);
create index if not exists engagement_tester_access_assigned_by_idx on public.engagement_tester_access (assigned_by);

alter table public.engagement_tester_access enable row level security;

-- No policies on purpose: service-role only.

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
                                            where t.id::text = a.resource_id and t.owner_id <> p_user))
                      and not (coalesce(a.resource_type, '') = 'engagement'
                               and exists (select 1 from public.engagement_tester_access t
                                            where t.engagement_id::text = a.resource_id and t.tester_id = p_user)))),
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
