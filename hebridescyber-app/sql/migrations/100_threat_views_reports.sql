-- Migration 100: Threat Watch views, priority, tags and mitigations (E-80
-- phase 7a, docs/THREAT-WATCH.md §3.8, §4.5; docs/ASSET-REGISTER.md §5.2,
-- §6.4, §6.5).
--
--   account_tags, asset_tags     the one tag vocabulary per account, on the
--                                asset register's assets. A tag filter on
--                                exposures means "on an asset with this tag".
--                                At most 200 tags an account and 20 an asset.
--   saved_views                  a person's saved filters, sort, grouping and
--                                columns, personal or shared with the team.
--                                scope says which page they belong to; only
--                                threat_exposures is used so far.
--   threat_exposure_mitigations  compensating controls. A mitigation lowers
--                                the priority. It never closes an exposure
--                                and never counts as a fix.
--   threat_exposures.priority    0 to 100, written by the engine
--                                (src/lib/threatWatch/priority.ts), with the
--                                reasons in words beside it.
--   threat_risk_acceptances.kind, scheduled_reports.kind / threat_view_id /
--   sections                     columns phase 7b uses. The defaults leave
--                                existing rows as they are.
--
-- Criticality and environment aren't repeated here: the register (assets,
-- migration 095) holds them for websites, devices and kit alike, and a
-- service takes its website's.
--
--   threat_exposure_matches()    the one WHERE behind the dashboard, saved
--   threat_exposure_page()       views and the public API, so a filter can't
--   threat_exposure_groups()     mean two things. Service role only: the
--                                routes check who is asking and validate the
--                                filters first (src/lib/threatWatch/filters.ts).
--
-- RLS: SELECT where caller_can_view_owner(owner); asset_tags also follow
-- their asset, so device tags are the account owner's alone; a personal view
-- is read by its creator only. No client write policy.
--
-- Idempotent — safe to re-run.

-- ---------------------------------------------------------------------------
-- Tags
-- ---------------------------------------------------------------------------
create table if not exists public.account_tags (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  name text not null check (length(name) between 1 and 40 and name = btrim(name)),
  description text check (length(description) <= 200),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create unique index if not exists account_tags_owner_name_idx on public.account_tags (owner, lower(name));

create table if not exists public.asset_tags (
  asset_id uuid not null references public.assets (id) on delete cascade,
  tag_id uuid not null references public.account_tags (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  tagged_by uuid references auth.users (id) on delete set null,
  tagged_at timestamptz not null default now(),
  primary key (asset_id, tag_id)
);

create index if not exists asset_tags_tag_idx on public.asset_tags (tag_id);
create index if not exists asset_tags_owner_idx on public.asset_tags (owner);

-- The limits, and that a tag and its asset belong to the same account, hold
-- whoever writes. The row locks make two people adding at once count in turn.
create or replace function public.account_tags_guard()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('account_tags:' || new.owner::text, 0));
  if (select count(*) from public.account_tags t where t.owner = new.owner) >= 200 then
    raise exception 'account_tags_limit' using errcode = 'check_violation';
  end if;
  return new;
end;
$$;

drop trigger if exists account_tags_limit on public.account_tags;
create trigger account_tags_limit
  before insert on public.account_tags
  for each row execute function public.account_tags_guard();

create or replace function public.asset_tags_guard()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  perform 1 from public.assets a where a.id = new.asset_id and a.owner = new.owner for update;
  if not found then
    raise exception 'asset_tags_owner' using errcode = 'foreign_key_violation';
  end if;
  if not exists (select 1 from public.account_tags t where t.id = new.tag_id and t.owner = new.owner) then
    raise exception 'asset_tags_owner' using errcode = 'foreign_key_violation';
  end if;
  if (select count(*) from public.asset_tags t where t.asset_id = new.asset_id and t.tag_id <> new.tag_id) >= 20 then
    raise exception 'asset_tags_limit' using errcode = 'check_violation';
  end if;
  return new;
end;
$$;

drop trigger if exists asset_tags_limit on public.asset_tags;
create trigger asset_tags_limit
  before insert on public.asset_tags
  for each row execute function public.asset_tags_guard();

-- ---------------------------------------------------------------------------
-- Saved views
-- ---------------------------------------------------------------------------
create table if not exists public.saved_views (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  -- Null once that person's login is deleted: a shared view stays for the
  -- team, a personal one is unreadable and the clean-up job removes it.
  created_by uuid references auth.users (id) on delete set null,
  scope text not null check (scope in ('findings', 'threat_exposures', 'assets')),
  name text not null check (length(name) between 1 and 80 and name = btrim(name)),
  shared boolean not null default false,
  is_default boolean not null default false,
  -- Validated by the scope's zod schema on the way in and again on the way out.
  filters jsonb not null default '{}'::jsonb check (jsonb_typeof(filters) = 'object' and octet_length(filters::text) <= 4096),
  sort text not null check (sort ~ '^[a-z_]{1,40}$'),
  group_by text check (group_by ~ '^[a-z_]{1,40}$'),
  columns text[] not null default '{}' check (cardinality(columns) <= 30),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index if not exists saved_views_name_idx on public.saved_views (owner, created_by, scope, lower(name));
create unique index if not exists saved_views_one_default_idx on public.saved_views (owner, created_by, scope) where is_default;

-- ---------------------------------------------------------------------------
-- Mitigations
-- ---------------------------------------------------------------------------
create table if not exists public.threat_exposure_mitigations (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  exposure_id uuid not null references public.threat_exposures (id) on delete cascade,
  description text not null check (length(description) between 3 and 500),
  recorded_by uuid references auth.users (id) on delete set null,
  recorded_at timestamptz not null default now(),
  -- Kept after removal: it is the record of what was in place, and when.
  removed_at timestamptz,
  removed_by uuid references auth.users (id) on delete set null
);

create index if not exists threat_mitigations_exposure_idx on public.threat_exposure_mitigations (exposure_id, recorded_at desc);
create index if not exists threat_mitigations_active_idx on public.threat_exposure_mitigations (owner, exposure_id) where removed_at is null;

-- ---------------------------------------------------------------------------
-- New columns
-- ---------------------------------------------------------------------------
alter table public.threat_exposures add column if not exists priority smallint not null default 0;
-- The score's reasons in words, written with it so the two can't disagree.
alter table public.threat_exposures add column if not exists priority_reason text not null default '';
alter table public.threat_exposures drop constraint if exists threat_exposures_priority_range;
alter table public.threat_exposures add constraint threat_exposures_priority_range check (priority between 0 and 100 and length(priority_reason) <= 500);

create index if not exists threat_exposures_owner_priority_idx on public.threat_exposures (owner, priority desc, id);
create index if not exists threat_exposures_owner_due_idx on public.threat_exposures (owner, due_at);

alter table public.threat_risk_acceptances add column if not exists kind text not null default 'accept_risk';
alter table public.threat_risk_acceptances drop constraint if exists threat_risk_kind;
alter table public.threat_risk_acceptances add constraint threat_risk_kind check (kind in ('accept_risk', 'not_affected'));

alter table public.scheduled_reports add column if not exists kind text not null default 'scan';
alter table public.scheduled_reports add column if not exists threat_view_id uuid references public.saved_views (id) on delete set null;
alter table public.scheduled_reports add column if not exists sections jsonb;
alter table public.scheduled_reports drop constraint if exists scheduled_reports_kind;
alter table public.scheduled_reports add constraint scheduled_reports_kind check (kind in ('scan', 'threat_watch'));
alter table public.scheduled_reports drop constraint if exists scheduled_reports_sections;
alter table public.scheduled_reports add constraint scheduled_reports_sections check (sections is null or (jsonb_typeof(sections) = 'array' and octet_length(sections::text) <= 2048));

create index if not exists scheduled_reports_threat_view_idx on public.scheduled_reports (threat_view_id) where threat_view_id is not null;

-- ---------------------------------------------------------------------------
-- RLS
-- ---------------------------------------------------------------------------
alter table public.account_tags enable row level security;
alter table public.asset_tags enable row level security;
alter table public.saved_views enable row level security;
alter table public.threat_exposure_mitigations enable row level security;

drop policy if exists "Account and team can view tags" on public.account_tags;
create policy "Account and team can view tags"
  on public.account_tags for select to authenticated
  using (public.caller_can_view_owner(owner));

drop policy if exists "Account and team can view asset tags" on public.asset_tags;
create policy "Account and team can view asset tags"
  on public.asset_tags for select to authenticated
  using (public.caller_can_view_owner(owner) and public.caller_can_view_asset(asset_id));

drop policy if exists "Creator can view their views, the team shared ones" on public.saved_views;
create policy "Creator can view their views, the team shared ones"
  on public.saved_views for select to authenticated
  using (public.caller_can_view_owner(owner) and (shared or created_by = auth.uid()));

drop policy if exists "Account and team can view threat mitigations" on public.threat_exposure_mitigations;
create policy "Account and team can view threat mitigations"
  on public.threat_exposure_mitigations for select to authenticated
  using (public.caller_can_view_owner(owner));

-- ---------------------------------------------------------------------------
-- The shared filter
-- ---------------------------------------------------------------------------
-- p_filters is what filters.ts's toSqlFilters() produces, never raw input:
--   threat[], verdict[], confidence[], asset_kind[], criticality[],
--   environment[] ("none" = not set), tag[] (ids, "none" = untagged),
--   status[] (statuses, "open+mitigated" = open with a control in place),
--   asset, assignee (an id or "unassigned"), deadline[], kev, min_epss,
--   first_seen_from, first_seen_to (exclusive), q (a lower-case LIKE prefix).
-- Only published threats, named as their published version names them. KEV and
-- EPSS count only the CVEs that version lists.
create or replace function public.threat_exposure_matches(p_owner uuid, p_filters jsonb, p_now timestamptz)
returns table (
  exposure_id uuid,
  threat_id uuid,
  threat_slug text,
  threat_name text,
  threat_severity text,
  threat_kev boolean,
  threat_epss numeric,
  asset_id uuid,
  asset_kind text,
  asset_label text,
  register_asset_id uuid,
  criticality text,
  environment text,
  mitigated boolean,
  verdict text,
  status text,
  assignee uuid,
  priority smallint,
  active_due_at timestamptz,
  first_seen_at timestamptz
)
language sql
stable
set search_path = public, pg_temp
as $$
  with published as materialized (
    select
      t.id,
      t.slug,
      v.snapshot ->> 'name' as name,
      v.snapshot ->> 'severity' as severity,
      coalesce(bool_or(c.kev_date_added is not null), false) as kev,
      max(c.epss)::numeric as epss
    from threats t
    join threat_versions v on v.threat_id = t.id and v.version = t.current_version
    left join threat_cves c on c.threat_id = t.id and (v.snapshot -> 'cves') ? c.cve_id
    where t.status = 'published'
      and (not p_filters ? 'threat' or t.slug in (select jsonb_array_elements_text(p_filters -> 'threat')))
    group by t.id, t.slug, v.snapshot ->> 'name', v.snapshot ->> 'severity'
  ),
  context as materialized (
    select
      ta.id,
      ta.kind,
      ta.label,
      a.id as register_id,
      coalesce(a.criticality, 'normal') as criticality,
      a.environment
    from threat_assets ta
    left join assets a
      on a.owner = ta.owner
      and a.kind = case when ta.kind = 'service' then 'web_host' else ta.kind end
      and a.asset_key = case when ta.kind = 'service' then regexp_replace(ta.asset_key, ':[0-9]+/[a-z]+$', '') else ta.asset_key end
    where ta.owner = p_owner
      and (not p_filters ? 'asset' or ta.id = (p_filters ->> 'asset')::uuid)
      and (not p_filters ? 'asset_kind' or ta.kind in (select jsonb_array_elements_text(p_filters -> 'asset_kind')))
      and (not p_filters ? 'q' or lower(ta.label) like (p_filters ->> 'q'))
      and (not p_filters ? 'criticality' or coalesce(a.criticality, 'normal') in (select jsonb_array_elements_text(p_filters -> 'criticality')))
      and (not p_filters ? 'environment' or coalesce(a.environment, 'none') in (select jsonb_array_elements_text(p_filters -> 'environment')))
      and (
        not p_filters ? 'tag'
        or exists (
          select 1 from asset_tags at
          where at.asset_id = a.id and at.tag_id::text in (select jsonb_array_elements_text(p_filters -> 'tag'))
        )
        or ((p_filters -> 'tag') ? 'none' and not exists (select 1 from asset_tags at where at.asset_id = a.id))
      )
  ),
  controls as materialized (
    select distinct m.exposure_id from threat_exposure_mitigations m where m.owner = p_owner and m.removed_at is null
  ),
  found as (
    select
      e.id,
      p.id as threat_id, p.slug, p.name, p.severity, p.kev, p.epss,
      x.id as asset_id, x.kind, x.label, x.register_id, x.criticality, x.environment,
      c.exposure_id is not null as mitigated,
      e.verdict, e.status, e.assignee, e.priority, e.first_seen_at,
      -- A deadline only runs while there is something left to fix (sweep.ts).
      case when e.status in ('open', 'in_progress', 'patched_unverified', 'risk_requested') then e.due_at end as active_due_at
    from threat_exposures e
    join published p on p.id = e.threat_id
    join context x on x.id = e.asset_id
    left join controls c on c.exposure_id = e.id
    where e.owner = p_owner
      and (not p_filters ? 'verdict' or e.verdict in (select jsonb_array_elements_text(p_filters -> 'verdict')))
      and (not p_filters ? 'confidence' or e.confidence in (select jsonb_array_elements_text(p_filters -> 'confidence')))
      and (
        not p_filters ? 'assignee'
        or case when p_filters ->> 'assignee' = 'unassigned' then e.assignee is null else e.assignee::text = p_filters ->> 'assignee' end
      )
      and (not p_filters ? 'kev' or p.kev = (p_filters ->> 'kev')::boolean)
      and (not p_filters ? 'min_epss' or p.epss >= (p_filters ->> 'min_epss')::numeric)
      and (not p_filters ? 'first_seen_from' or e.first_seen_at >= (p_filters ->> 'first_seen_from')::timestamptz)
      and (not p_filters ? 'first_seen_to' or e.first_seen_at < (p_filters ->> 'first_seen_to')::timestamptz)
  )
  select
    f.id, f.threat_id, f.slug, f.name, f.severity, f.kev, f.epss,
    f.asset_id, f.kind, f.label, f.register_id, f.criticality, f.environment,
    f.mitigated, f.verdict, f.status, f.assignee, f.priority, f.active_due_at, f.first_seen_at
  from found f
  where (
      not p_filters ? 'status'
      or (case when f.status = 'open' and f.mitigated then 'open+mitigated' else f.status end) in (select jsonb_array_elements_text(p_filters -> 'status'))
    )
    and (
      not p_filters ? 'deadline'
      or ((p_filters -> 'deadline') ? 'overdue' and f.active_due_at < p_now)
      or ((p_filters -> 'deadline') ? 'due_soon' and f.active_due_at >= p_now and f.active_due_at < p_now + interval '7 days')
      or ((p_filters -> 'deadline') ? 'on_time' and f.active_due_at >= p_now + interval '7 days')
    );
$$;

-- One page, in a total order that ends on the id. p_after is the last row's
-- { k, id } as this function returned it (sort_key, id).
create or replace function public.threat_exposure_page(
  p_owner uuid,
  p_filters jsonb,
  p_now timestamptz,
  p_sort text,
  p_after jsonb,
  p_limit integer
)
returns table (
  id uuid,
  sort_key text,
  threat_slug text,
  threat_name text,
  threat_severity text,
  threat_kev boolean,
  threat_epss numeric,
  asset_id uuid,
  asset_kind text,
  asset_label text,
  register_asset_id uuid,
  criticality text,
  environment text,
  tags jsonb,
  mitigated boolean,
  verdict text,
  confidence text,
  reason text,
  evidence jsonb,
  status text,
  check_error jsonb,
  assignee uuid,
  priority smallint,
  priority_reason text,
  due_at timestamptz,
  first_seen_at timestamptz,
  last_checked_at timestamptz,
  last_changed_at timestamptz
)
language plpgsql
stable
set search_path = public, pg_temp
as $$
declare
  v_order text;
  v_key text;
  v_after text;
begin
  if jsonb_typeof(p_after) = 'null' then
    p_after := null;
  end if;
  case p_sort
    when 'priority' then
      v_order := 'm.priority desc, m.exposure_id';
      v_key := 'm.priority::text';
      v_after := '(m.priority < ($4 ->> ''k'')::smallint or (m.priority = ($4 ->> ''k'')::smallint and m.exposure_id > ($4 ->> ''id'')::uuid))';
    when 'due' then
      v_order := 'm.active_due_at asc nulls last, m.exposure_id';
      v_key := 'to_jsonb(m.active_due_at) #>> ''{}''';
      v_after := 'case when $4 ->> ''k'' is null then m.active_due_at is null and m.exposure_id > ($4 ->> ''id'')::uuid'
        || ' else m.active_due_at is null or m.active_due_at > ($4 ->> ''k'')::timestamptz or (m.active_due_at = ($4 ->> ''k'')::timestamptz and m.exposure_id > ($4 ->> ''id'')::uuid) end';
    when 'first_seen' then
      v_order := 'm.first_seen_at desc, m.exposure_id';
      v_key := 'to_jsonb(m.first_seen_at) #>> ''{}''';
      v_after := '(m.first_seen_at < ($4 ->> ''k'')::timestamptz or (m.first_seen_at = ($4 ->> ''k'')::timestamptz and m.exposure_id > ($4 ->> ''id'')::uuid))';
    when 'asset' then
      v_order := 'm.asset_label, m.exposure_id';
      v_key := 'm.asset_label';
      v_after := '(m.asset_label > $4 ->> ''k'' or (m.asset_label = $4 ->> ''k'' and m.exposure_id > ($4 ->> ''id'')::uuid))';
    else
      raise exception 'threat_exposure_page: unknown sort' using errcode = 'invalid_parameter_value';
  end case;

  return query execute format(
    $q$
      with found as (
        select m.*, %s as page_key
        from public.threat_exposure_matches($1, $2, $3) m
        where $4 is null or %s
        order by %s
        limit $5
      ),
      page as (
        select m.*, row_number() over (order by %s) as position from found m
      )
      select
        e.id, p.page_key, p.threat_slug, p.threat_name, p.threat_severity, p.threat_kev, p.threat_epss,
        p.asset_id, p.asset_kind, p.asset_label, p.register_asset_id, p.criticality, p.environment,
        coalesce((
          select jsonb_agg(jsonb_build_object('id', t.id, 'name', t.name) order by lower(t.name))
          from public.asset_tags at join public.account_tags t on t.id = at.tag_id
          where at.asset_id = p.register_asset_id
        ), '[]'::jsonb),
        p.mitigated, e.verdict, e.confidence, e.reason, e.evidence, e.status, e.check_error, e.assignee,
        e.priority, e.priority_reason, e.due_at, e.first_seen_at, e.last_checked_at, e.last_changed_at
      from page p
      join public.threat_exposures e on e.id = p.exposure_id
      order by p.position
    $q$,
    v_key, v_after, v_order, v_order
  )
  using p_owner, p_filters, p_now, p_after, greatest(1, least(coalesce(p_limit, 50), 101));
end;
$$;

-- Counts for a grouping, the group with the most urgent item first. 'none' is
-- one row with the total. An asset with two tags is counted under both; with
-- a tag filter on, only the tags asked for are headings.
create or replace function public.threat_exposure_groups(p_owner uuid, p_filters jsonb, p_now timestamptz, p_group text)
returns table (group_key text, group_label text, total bigint, exposed bigint, possibly bigint, overdue bigint, top_priority smallint)
language sql
stable
set search_path = public, pg_temp
as $$
  with matched as materialized (
    select * from public.threat_exposure_matches(p_owner, p_filters, p_now)
  ),
  keyed as (
    select m.*, null::text as k, null::text as label from matched m where p_group = 'none'
    union all
    select m.*, m.threat_slug, m.threat_name from matched m where p_group = 'threat'
    union all
    select m.*, m.asset_id::text, m.asset_label from matched m where p_group = 'asset'
    union all
    select m.*, coalesce(m.assignee::text, 'unassigned'), null from matched m where p_group = 'owner'
    union all
    select m.*, coalesce(t.id::text, 'none'), t.name
    from matched m
    left join asset_tags at on at.asset_id = m.register_asset_id
    left join account_tags t on t.id = at.tag_id
    where p_group = 'tag'
      and (not p_filters ? 'tag' or coalesce(t.id::text, 'none') in (select jsonb_array_elements_text(p_filters -> 'tag')))
  )
  select
    k,
    label,
    count(*),
    count(*) filter (where verdict = 'exposed'),
    count(*) filter (where verdict = 'possibly_exposed'),
    count(*) filter (where active_due_at < p_now),
    max(priority)
  from keyed
  group by k, label
  order by max(priority) desc, count(*) desc, label, k
  limit 200;
$$;

revoke all on function public.threat_exposure_matches(uuid, jsonb, timestamptz) from public, anon, authenticated;
revoke all on function public.threat_exposure_page(uuid, jsonb, timestamptz, text, jsonb, integer) from public, anon, authenticated;
revoke all on function public.threat_exposure_groups(uuid, jsonb, timestamptz, text) from public, anon, authenticated;
grant execute on function public.threat_exposure_matches(uuid, jsonb, timestamptz) to service_role;
grant execute on function public.threat_exposure_page(uuid, jsonb, timestamptz, text, jsonb, integer) to service_role;
grant execute on function public.threat_exposure_groups(uuid, jsonb, timestamptz, text) to service_role;
