-- 099_account_erasure.sql
--
-- Lets an account be erased (/privacy: within 30 days of a request) whatever
-- the person left behind. Four links to auth.users had no ON DELETE rule, so
-- Postgres refused to delete anyone with an audit entry, and asking for
-- deletion writes one. They become ON DELETE SET NULL, like every later one:
--   audit_logs.actor        (001)
--   blog_posts.author_id    (002)
--   org_members.invited_by  (034)
--   ip_allowlist.created_by (037)
-- tests/db/accountErasure.db.test.ts fails if a new link has no rule.
--
-- An approved phishing template (089) also had to name its approver, which
-- refused to erase them. The approval date, set with the approver, now counts.
--
-- Threat Watch's history (090 threat_versions, 092 threat_exposure_events)
-- refuses every update, including the one that ON DELETE SET NULL makes. Its
-- triggers now let that one through, and still refuse any direct update.
--
-- clear_audit_identity() then removes the person from the audit entries that
-- stay. Called by src/lib/accountErasure.ts with the service role only.
--
-- Idempotent: a link that already has a rule is left alone, and the check is
-- dropped by name and re-added. Functions are replaced.

do $$
declare
  fk record;
begin
  for fk in
    select c.conrelid::regclass as tbl, c.conname, a.attname
      from pg_constraint c
      join pg_attribute a on a.attrelid = c.conrelid and a.attnum = c.conkey[1]
     where c.contype = 'f'
       and c.confrelid = 'auth.users'::regclass
       and c.confdeltype in ('a', 'r')
       and cardinality(c.conkey) = 1
       and (c.conrelid, a.attname) in (
         ('public.audit_logs'::regclass, 'actor'),
         ('public.blog_posts'::regclass, 'author_id'),
         ('public.org_members'::regclass, 'invited_by'),
         ('public.ip_allowlist'::regclass, 'created_by'))
  loop
    execute format('alter table %s drop constraint %I', fk.tbl, fk.conname);
    execute format('alter table %s add constraint %I foreign key (%I) references auth.users (id) on delete set null',
                   fk.tbl, fk.conname, fk.attname);
  end loop;
end $$;

alter table public.phishing_templates drop constraint if exists phishing_templates_approved_has_approver;
alter table public.phishing_templates
  add constraint phishing_templates_approved_has_approver check (
    status <> 'approved' or approved_by is not null or approved_at is not null or sole_approver
  );

-- pg_trigger_depth() > 1: the update comes from another trigger, here the
-- foreign key's own, and not from a query.
create or replace function public.threat_versions_immutable()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if pg_trigger_depth() > 1 and new.published_by is null
     and to_jsonb(new) - 'published_by' = to_jsonb(old) - 'published_by' then
    return new;
  end if;
  raise exception 'threat_versions rows are immutable: publish a new version instead';
end;
$$;

create or replace function public.threat_exposure_events_append_only()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if pg_trigger_depth() > 1 and new.actor is null
     and to_jsonb(new) - 'actor' = to_jsonb(old) - 'actor' then
    return new;
  end if;
  raise exception 'threat_exposure_events rows are append-only';
end;
$$;

-- Removes one person from audit_logs and returns how many entries name them.
-- With p_apply false it only counts.
--   - Entries of the person's own account keep the action, type and time; the
--     details go. Someone else who acted there (staff, a team member) is kept.
--   - Entries of any other account keep their details, with the person's id
--     and address replaced by [erased].
--   - A Stripe event keeps its id: the webhook uses it to ignore repeats.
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
  return v_count;
end;
$$;

revoke all on function public.clear_audit_identity(uuid, text, boolean) from public;
revoke all on function public.clear_audit_identity(uuid, text, boolean) from anon, authenticated;
grant execute on function public.clear_audit_identity(uuid, text, boolean) to service_role;
