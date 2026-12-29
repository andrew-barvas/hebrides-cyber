-- Migration 177: adding a system to a test that is already authorised, or putting
-- back one that was taken out (src/lib/engagementScopeRequests.ts,
-- docs/ARCHITECTURE-NOTES.md "Adding a system to a running test").
--
--   engagement_scope_requests
--       one row for each time it is asked for. The customer signs it, then someone
--       who didn't ask or sign approves it. Until then nothing here is scope: the
--       checks before a test read engagement_scope_hosts, so a system that is only
--       waiting or signed is refused like any other that isn't listed.
--   ask_scope_add(), sign_scope_add(), approve_scope_add(), end_scope_add()
--       each locks the engagement first, as abort_engagement() and
--       take_system_out() do, so a stop and an approval take turns. Approving puts
--       the system in scope and records its permission in one transaction.
--   engagement_scope_versions
--       the whole scope as it stood after each change since the test was
--       authorised, and who agreed to it. Kept as written.
--   engagement_scope_hosts.joined_at
--       set on a row added part-way: it was not tested before then. Kept on the
--       row that rules it out again.
--
-- A request still open when testing ends or is stopped lapses (trigger).
-- Service role only: the routes decide who may ask. Idempotent.

alter table public.engagement_scope_hosts add column if not exists joined_at timestamptz;
grant select (joined_at) on public.engagement_scope_hosts to anon, authenticated;

create table if not exists public.engagement_scope_requests (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null,
  host text not null check (length(host) between 1 and 253),
  asset_id uuid references public.assets (id) on delete set null,
  put_back boolean not null,
  reason text not null check (length(reason) between 1 and 500),
  status text not null default 'asked' check (status in ('asked', 'signed', 'approved', 'refused', 'withdrawn', 'lapsed')),
  asked_by uuid not null,
  asked_at timestamptz not null default now(),
  -- What the customer agreed to, word for word, and the terms behind it.
  wording text,
  agreed jsonb,
  signed_by uuid,
  signed_at timestamptz,
  authorisation_expires_at timestamptz,
  decided_by uuid,
  decided_at timestamptz,
  decision_note text check (length(decision_note) <= 500),
  constraint engagement_scope_requests_signed check (
    status not in ('signed', 'approved') or (wording is not null and agreed is not null and signed_by is not null and signed_at is not null and authorisation_expires_at is not null)
  ),
  constraint engagement_scope_requests_two_people check (
    status <> 'approved' or (decided_by is not null and decided_by <> asked_by and decided_by <> signed_by and decided_by <> owner)
  )
);
create unique index if not exists engagement_scope_requests_one_open on public.engagement_scope_requests (engagement_id, host) where status in ('asked', 'signed');
create index if not exists engagement_scope_requests_by_engagement on public.engagement_scope_requests (engagement_id, asked_at);
create index if not exists engagement_scope_requests_asset_idx on public.engagement_scope_requests (asset_id) where asset_id is not null;

create table if not exists public.engagement_scope_versions (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null,
  version integer not null check (version > 0),
  kind text not null check (kind in ('authorised', 'added', 'put_back', 'taken_out')),
  host text,
  in_scope text[] not null,
  excluded text[] not null,
  taken_out text[] not null,
  asked_by uuid,
  signed_by uuid,
  approved_by uuid,
  created_at timestamptz not null default now(),
  unique (engagement_id, version)
);

alter table public.engagement_scope_requests enable row level security;
alter table public.engagement_scope_versions enable row level security;
revoke all on table public.engagement_scope_requests, public.engagement_scope_versions from anon, authenticated;

-- A version goes only with its engagement. Runs as its owner so that check can't
-- be hidden from it by a row policy.
create or replace function public.keep_scope_version_row()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if tg_op = 'DELETE' and not exists (select 1 from public.engagements where id = old.engagement_id) then
    return old;
  end if;
  raise exception 'a kept version of the scope cannot be changed or deleted';
end;
$$;

revoke all on function public.keep_scope_version_row() from public;
revoke all on function public.keep_scope_version_row() from anon, authenticated;

drop trigger if exists engagement_scope_versions_keep on public.engagement_scope_versions;
create trigger engagement_scope_versions_keep before update or delete on public.engagement_scope_versions
  for each row execute function public.keep_scope_version_row();

-- Keeps the scope as it is now. Its callers hold the engagement's lock, so
-- versions are numbered in the order they happened.
create or replace function public.record_scope_version(p_engagement_id uuid, p_kind text, p_host text, p_asked_by uuid, p_signed_by uuid, p_approved_by uuid)
returns integer
language plpgsql
set search_path = public
as $$
declare
  v_version integer;
begin
  insert into engagement_scope_versions (engagement_id, owner, version, kind, host, in_scope, excluded, taken_out, asked_by, signed_by, approved_by)
  select e.id, e.owner,
    1 + coalesce((select max(v.version) from engagement_scope_versions v where v.engagement_id = e.id), 0),
    p_kind, p_host,
    array(select h.host from engagement_scope_hosts h where h.engagement_id = e.id and h.removed_at is null and h.included order by h.host),
    array(select h.host from engagement_scope_hosts h where h.engagement_id = e.id and h.removed_at is null and not h.included and h.taken_out_at is null order by h.host),
    array(select h.host from engagement_scope_hosts h where h.engagement_id = e.id and h.removed_at is null and h.taken_out_at is not null order by h.host),
    p_asked_by, p_signed_by, p_approved_by
  from engagements e where e.id = p_engagement_id
  returning version into v_version;
  return v_version;
end;
$$;

revoke all on function public.record_scope_version(uuid, text, text, uuid, uuid, uuid) from public;
revoke all on function public.record_scope_version(uuid, text, text, uuid, uuid, uuid) from anon, authenticated;
grant execute on function public.record_scope_version(uuid, text, text, uuid, uuid, uuid) to service_role;

create or replace function public.follow_engagement_scope()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.state = 'authorised' and old.state not in ('authorised', 'in_window') then
    perform record_scope_version(new.id, 'authorised', null, null, new.owner, new.approved_by);
  end if;
  if new.state not in ('authorised', 'in_window') then
    update engagement_scope_requests set status = 'lapsed', decided_at = now()
      where engagement_id = new.id and status in ('asked', 'signed');
  end if;
  return null;
end;
$$;

revoke all on function public.follow_engagement_scope() from public;
revoke all on function public.follow_engagement_scope() from anon, authenticated;

drop trigger if exists engagements_follow_scope on public.engagements;
create trigger engagements_follow_scope after update of state on public.engagements
  for each row when (old.state is distinct from new.state) execute function public.follow_engagement_scope();

-- Tests already authorised start from the scope as it is now.
do $$
declare
  v record;
begin
  for v in
    select id, owner, approved_by from public.engagements e
    where state in ('authorised', 'in_window') and not exists (select 1 from public.engagement_scope_versions s where s.engagement_id = e.id)
  loop
    perform public.record_scope_version(v.id, 'authorised', null, null, v.owner, v.approved_by);
  end loop;
end;
$$;

-- Null when the test is running and its dates allow more testing, or why not.
-- Locks the engagement until the caller's transaction ends.
create or replace function public.scope_add_blocked(p_engagement_id uuid)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v engagements%rowtype;
begin
  select * into v from engagements where id = p_engagement_id for update;
  if not found then
    return jsonb_build_object('outcome', 'not_found');
  end if;
  if v.state not in ('authorised', 'in_window') then
    return jsonb_build_object('outcome', 'not_running', 'state', v.state);
  end if;
  if (v.window_end > now()) is not true or v.expires_at <= now() then
    return jsonb_build_object('outcome', 'ended');
  end if;
  return null;
end;
$$;

revoke all on function public.scope_add_blocked(uuid) from public;
revoke all on function public.scope_add_blocked(uuid) from anon, authenticated;
grant execute on function public.scope_add_blocked(uuid) to service_role;

create or replace function public.ask_scope_add(p_engagement_id uuid, p_host text, p_reason text, p_by uuid, p_asset_id uuid)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_blocked jsonb := scope_add_blocked(p_engagement_id);
  v_row engagement_scope_hosts%rowtype;
  v_id uuid;
begin
  if v_blocked is not null then
    return v_blocked;
  end if;
  select * into v_row from engagement_scope_hosts where engagement_id = p_engagement_id and host = p_host and removed_at is null;
  if v_row.included then
    return jsonb_build_object('outcome', 'already_in');
  end if;
  -- Ruled out from the start: the permissions already signed say it must not be tested.
  if v_row.id is not null and v_row.taken_out_at is null then
    return jsonb_build_object('outcome', 'ruled_out');
  end if;
  if exists (select 1 from engagement_scope_requests where engagement_id = p_engagement_id and host = p_host and status in ('asked', 'signed')) then
    return jsonb_build_object('outcome', 'already_asked');
  end if;
  if (select count(*) from engagement_scope_requests where engagement_id = p_engagement_id) >= 200 then
    return jsonb_build_object('outcome', 'too_many');
  end if;
  insert into engagement_scope_requests (engagement_id, owner, host, asset_id, put_back, reason, asked_by)
    select id, owner, p_host, p_asset_id, v_row.id is not null, p_reason, p_by from engagements where id = p_engagement_id
    returning id into v_id;
  return jsonb_build_object('outcome', 'asked', 'id', v_id, 'put_back', v_row.id is not null);
end;
$$;

revoke all on function public.ask_scope_add(uuid, text, text, uuid, uuid) from public;
revoke all on function public.ask_scope_add(uuid, text, text, uuid, uuid) from anon, authenticated;
grant execute on function public.ask_scope_add(uuid, text, text, uuid, uuid) to service_role;

create or replace function public.sign_scope_add(p_engagement_id uuid, p_request_id uuid, p_by uuid, p_wording text, p_agreed jsonb, p_expires_at timestamptz)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_blocked jsonb := scope_add_blocked(p_engagement_id);
  v engagement_scope_requests%rowtype;
begin
  if v_blocked is not null then
    return v_blocked;
  end if;
  select * into v from engagement_scope_requests where id = p_request_id and engagement_id = p_engagement_id;
  if v.status is distinct from 'asked' then
    return jsonb_build_object('outcome', 'not_open');
  end if;
  if p_by <> v.owner then
    return jsonb_build_object('outcome', 'not_owner');
  end if;
  update engagement_scope_requests
    set status = 'signed', wording = p_wording, agreed = p_agreed, signed_by = p_by, signed_at = now(), authorisation_expires_at = p_expires_at
    where id = v.id;
  return jsonb_build_object('outcome', 'signed', 'host', v.host);
end;
$$;

revoke all on function public.sign_scope_add(uuid, uuid, uuid, text, jsonb, timestamptz) from public;
revoke all on function public.sign_scope_add(uuid, uuid, uuid, text, jsonb, timestamptz) from anon, authenticated;
grant execute on function public.sign_scope_add(uuid, uuid, uuid, text, jsonb, timestamptz) to service_role;

create or replace function public.approve_scope_add(p_engagement_id uuid, p_request_id uuid, p_by uuid)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_blocked jsonb := scope_add_blocked(p_engagement_id);
  v engagement_scope_requests%rowtype;
  v_row engagement_scope_hosts%rowtype;
  v_kind text;
begin
  if v_blocked is not null then
    return v_blocked;
  end if;
  select * into v from engagement_scope_requests where id = p_request_id and engagement_id = p_engagement_id;
  if v.status = 'asked' then
    return jsonb_build_object('outcome', 'not_signed');
  end if;
  if v.status is distinct from 'signed' then
    return jsonb_build_object('outcome', 'not_open');
  end if;
  if p_by in (v.asked_by, v.signed_by, v.owner) then
    return jsonb_build_object('outcome', 'same_person');
  end if;
  if v.authorisation_expires_at <= now() then
    return jsonb_build_object('outcome', 'signature_expired');
  end if;

  select * into v_row from engagement_scope_hosts where engagement_id = p_engagement_id and host = v.host and removed_at is null;
  if v_row.included then
    return jsonb_build_object('outcome', 'already_in');
  end if;
  if v_row.id is not null and v_row.taken_out_at is null then
    return jsonb_build_object('outcome', 'ruled_out');
  end if;
  -- A system has one live permission. Another running test may be using it.
  if exists (
    select 1 from offensive_scan_authorizations a join engagements o on o.id = a.engagement_id
    where a.owner = v.owner and a.target_host = v.host and a.revoked_at is null and a.engagement_id <> p_engagement_id
      and o.state in ('booked', 'scoped', 'authorised', 'in_window')
  ) then
    return jsonb_build_object('outcome', 'in_another_test');
  end if;

  update engagement_scope_hosts set removed_at = now() where id = v_row.id;
  insert into engagement_scope_hosts (engagement_id, owner, host, included, trust_group, added_by, asset_id, joined_at)
    values (p_engagement_id, v.owner, v.host, true, v_row.trust_group, p_by, coalesce(v.asset_id, v_row.asset_id), now());
  update offensive_scan_authorizations set revoked_at = now() where owner = v.owner and target_host = v.host and revoked_at is null;
  insert into offensive_scan_authorizations (owner, target_host, authorized_by, authorized_at, scope, expires_at, engagement_id, agreed)
    values (v.owner, v.host, v.signed_by, v.signed_at, v.wording, v.authorisation_expires_at, p_engagement_id, v.agreed);
  update engagement_scope_requests set status = 'approved', decided_by = p_by, decided_at = now() where id = v.id;
  v_kind := case when v_row.id is null then 'added' else 'put_back' end;
  return jsonb_build_object('outcome', 'approved', 'host', v.host, 'kind', v_kind,
    'version', record_scope_version(p_engagement_id, v_kind, v.host, v.asked_by, v.signed_by, p_by));
end;
$$;

revoke all on function public.approve_scope_add(uuid, uuid, uuid) from public;
revoke all on function public.approve_scope_add(uuid, uuid, uuid) from anon, authenticated;
grant execute on function public.approve_scope_add(uuid, uuid, uuid) to service_role;

-- Refusing or withdrawing only ever narrows, so it needs no running test.
create or replace function public.end_scope_add(p_engagement_id uuid, p_request_id uuid, p_by uuid, p_status text, p_note text)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_host text;
begin
  if p_status not in ('refused', 'withdrawn') then
    raise exception 'unknown ending %', p_status;
  end if;
  perform 1 from engagements where id = p_engagement_id for update;
  update engagement_scope_requests set status = p_status, decided_by = p_by, decided_at = now(), decision_note = p_note
    where id = p_request_id and engagement_id = p_engagement_id and status in ('asked', 'signed')
    returning host into v_host;
  if not found then
    return jsonb_build_object('outcome', 'not_open');
  end if;
  return jsonb_build_object('outcome', 'ended', 'host', v_host);
end;
$$;

revoke all on function public.end_scope_add(uuid, uuid, uuid, text, text) from public;
revoke all on function public.end_scope_add(uuid, uuid, uuid, text, text) from anon, authenticated;
grant execute on function public.end_scope_add(uuid, uuid, uuid, text, text) to service_role;

-- As in 174, and it now keeps joined_at and the version of the scope it leaves behind.
create or replace function public.take_system_out(p_engagement_id uuid, p_host text, p_reason text, p_by uuid)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_state text;
  v_row engagement_scope_hosts%rowtype;
  v_revoked integer;
  v_withdrawn integer;
  v_erased integer;
begin
  select state into v_state from engagements where id = p_engagement_id for update;
  if not found then
    return jsonb_build_object('outcome', 'not_found');
  end if;
  if v_state not in ('authorised', 'in_window') then
    return jsonb_build_object('outcome', 'not_running', 'state', v_state);
  end if;

  select * into v_row from engagement_scope_hosts where engagement_id = p_engagement_id and host = p_host and removed_at is null;
  if not found then
    return jsonb_build_object('outcome', 'not_listed');
  end if;

  if v_row.included then
    update engagement_scope_hosts set removed_at = now() where id = v_row.id;
    insert into engagement_scope_hosts (engagement_id, owner, host, included, trust_group, added_by, asset_id, joined_at, taken_out_at, taken_out_reason)
    values (p_engagement_id, v_row.owner, v_row.host, false, v_row.trust_group, p_by, v_row.asset_id, v_row.joined_at, now(), p_reason);
    perform record_scope_version(p_engagement_id, 'taken_out', p_host, p_by, null, null);
  end if;

  update offensive_scan_authorizations set revoked_at = now()
  where engagement_id = p_engagement_id and target_host = p_host and revoked_at is null;
  get diagnostics v_revoked = row_count;

  update exploit_simulations set status = 'withdrawn', status_changed_at = now()
  where engagement_id = p_engagement_id and status in ('planned', 'accepted', 'validation_scheduled')
    and plan -> 'items' @> jsonb_build_array(jsonb_build_object('host', p_host));
  get diagnostics v_withdrawn = row_count;

  update engagement_secrets set secret_sealed = null, username_sealed = null, erased_at = now()
  where engagement_id = p_engagement_id and host = p_host and kind = 'for_testing' and erased_at is null;
  get diagnostics v_erased = row_count;

  return jsonb_build_object(
    'outcome', case when v_row.included then 'taken_out' else 'already_out' end,
    'authorisations_revoked', v_revoked,
    'simulations_withdrawn', v_withdrawn,
    'sign_ins_erased', v_erased
  );
end;
$$;

revoke all on function public.take_system_out(uuid, text, text, uuid) from public;
revoke all on function public.take_system_out(uuid, text, text, uuid) from anon, authenticated;
grant execute on function public.take_system_out(uuid, text, text, uuid) to service_role;
