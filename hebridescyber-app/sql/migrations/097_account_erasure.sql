-- Migration 097: let an account erasure finish.
--
-- Deleting the auth user (npm run account:erase, the 30-day promise on
-- /privacy) relies on every table letting go of the user. Five places didn't:
--   audit_logs.actor, blog_posts.author_id, org_members.invited_by and
--   ip_allowlist.created_by referenced auth.users with no delete rule, so any
--   row naming the user refused the delete. Every deletion request writes an
--   audit row, so no requested erasure could have completed;
--   an approved phishing template had to name its approver, so clearing a
--   leaver's name from it broke a check.
--
-- scrub_audit_identity(): takes the person out of the audit log and keeps the
-- event (what and when) until retention removes it after 12 months.
--
-- Idempotent: safe to re-run.

do $$
declare
  col record;
  fk record;
begin
  for col in
    select * from (values
      ('audit_logs', 'actor'),
      ('blog_posts', 'author_id'),
      ('org_members', 'invited_by'),
      ('ip_allowlist', 'created_by')
    ) as t (tbl, name)
  loop
    -- Whatever the existing constraint is called.
    for fk in
      select c.conname
        from pg_constraint c
        join pg_attribute a on a.attrelid = c.conrelid and a.attnum = c.conkey[1]
       where c.contype = 'f'
         and c.conrelid = format('public.%I', col.tbl)::regclass
         and cardinality(c.conkey) = 1
         and a.attname = col.name
    loop
      execute format('alter table public.%I drop constraint %I', col.tbl, fk.conname);
    end loop;
    execute format(
      'alter table public.%I add constraint %I foreign key (%I) references auth.users (id) on delete set null',
      col.tbl, col.tbl || '_' || col.name || '_fkey', col.name
    );
  end loop;
end $$;

-- approved_at is set with approved_by and stays when the approver is erased.
alter table public.phishing_templates drop constraint if exists phishing_templates_approved_has_approver;
alter table public.phishing_templates
  add constraint phishing_templates_approved_has_approver check (
    status <> 'approved' or approved_by is not null or approved_at is not null or sole_approver
  );

-- Counts (p_dry_run) or clears a person's identity in audit_logs:
--   rows they caused: actor and actor_email;
--   rows of their account: owner;
--   either of those on their own account, and any row whose details name their
--   id or email: metadata, and target/resource_id when that is the person.
-- action, resource_type and created_at stay, and resource_id stays for other
-- resources: the Stripe webhook uses it to spot an event it has processed.
create or replace function public.scrub_audit_identity(p_user uuid, p_email text, p_dry_run boolean default true)
returns integer
language plpgsql
set search_path = ''
as $$
declare
  v_email text := nullif(lower(trim(p_email)), '');
  v_id text := p_user::text;
  v_count integer;
begin
  if p_user is null then
    raise exception 'p_user is required';
  end if;

  if p_dry_run then
    select count(*) into v_count
      from public.audit_logs a
     where a.actor = p_user
        or a.owner = p_user
        or lower(a.actor_email) = v_email
        or lower(a.target) in (v_id, v_email)
        or lower(a.resource_id) in (v_id, v_email)
        or strpos(lower(a.metadata::text), v_id) > 0
        or strpos(lower(a.metadata::text), '"' || v_email || '"') > 0;
    return v_count;
  end if;

  update public.audit_logs a
     set actor = case when a.actor = p_user then null else a.actor end,
         actor_email = case when a.actor = p_user or lower(a.actor_email) = v_email then null else a.actor_email end,
         owner = case when a.owner = p_user then null else a.owner end,
         target = case when lower(a.target) in (v_id, v_email) then null else a.target end,
         resource_id = case when lower(a.resource_id) in (v_id, v_email) then null else a.resource_id end,
         metadata = case
           when a.owner = p_user
             or (a.owner is null and (a.actor = p_user or lower(a.actor_email) = v_email))
             or strpos(lower(a.metadata::text), v_id) > 0
             or strpos(lower(a.metadata::text), '"' || v_email || '"') > 0
           then null else a.metadata end
   where a.actor = p_user
      or a.owner = p_user
      or lower(a.actor_email) = v_email
      or lower(a.target) in (v_id, v_email)
      or lower(a.resource_id) in (v_id, v_email)
      or strpos(lower(a.metadata::text), v_id) > 0
      or strpos(lower(a.metadata::text), '"' || v_email || '"') > 0;
  get diagnostics v_count = row_count;
  return v_count;
end;
$$;

revoke all on function public.scrub_audit_identity(uuid, text, boolean) from public;
revoke all on function public.scrub_audit_identity(uuid, text, boolean) from anon, authenticated;
grant execute on function public.scrub_audit_identity(uuid, text, boolean) to service_role;
