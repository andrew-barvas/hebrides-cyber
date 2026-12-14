-- Migration 090: Threat Watch catalogue (E-80 phase 1, docs/THREAT-WATCH.md §4.1).
--
-- A curated, versioned catalogue of the few major threats each month a small
-- business needs to act on: threat -> CVEs -> match rules -> safe checks ->
-- guidance -> sources. Curators (platform admins) edit the draft rows through
-- /api/admin/threats/**; publishing writes an immutable snapshot to
-- threat_versions and bumps threats.current_version. Customers are shown the
-- snapshot, never the draft being edited.
--
--   threats             one threat: name, status (draft/published/retired),
--                       severity, the curated text, origin (kev_auto when the
--                       6-hourly KEV run drafted it, curated by hand)
--   threat_cves         CVEs a threat covers, with the KEV, EPSS and
--                       public-exploit-code intel the KEV run refreshes
--   threat_versions     immutable published snapshots (an update trigger
--                       refuses any change)
--   threat_match_rules  declarative rules for the draft (validated by the zod
--                       schema in src/lib/threatWatch/catalogue.ts)
--   threat_safe_checks  allowlisted non-intrusive checks for the draft
--   threat_guidance     fix steps and the "patched isn't clean" checklist
--   threat_sources      citations
--
-- RLS: published threats, and their CVEs, versions, guidance and sources, are
-- readable by any signed-in user (a threat isn't customer data). Drafts,
-- retired threats, match rules and safe checks are service-role only, so a
-- customer never sees an unpublished draft. No client write policy anywhere:
-- every write goes through an admin route or the scheduled job with the
-- service role. The parent check is a SECURITY DEFINER function, so the child
-- policies never re-enter threats' own policy (rule 25).
--
-- Idempotent — safe to re-run.

create table if not exists public.threats (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,79}$'),
  name text not null check (length(name) between 1 and 120),
  status text not null default 'draft' check (status in ('draft', 'published', 'retired')),
  severity text not null default 'high' check (severity in ('critical', 'high', 'medium')),
  summary text not null default '' check (length(summary) <= 2000),
  affected_text text not null default '' check (length(affected_text) <= 2000),
  fix_text text not null default '' check (length(fix_text) <= 2000),
  mitigation_text text check (length(mitigation_text) <= 2000),
  blog_slug text check (blog_slug ~ '^[a-z0-9][a-z0-9-]{0,199}$'),
  disclosed_at date,
  published_at timestamptz,
  retired_at timestamptz,
  current_version integer not null default 0 check (current_version >= 0),
  origin text not null default 'curated' check (origin in ('kev_auto', 'curated')),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- A published threat always has a snapshot to show.
  constraint threats_published_has_version check (status <> 'published' or current_version > 0)
);

create index if not exists threats_status_idx on public.threats (status, published_at desc);

create table if not exists public.threat_cves (
  id uuid primary key default gen_random_uuid(),
  threat_id uuid not null references public.threats (id) on delete cascade,
  cve_id text not null check (cve_id ~ '^CVE-\d{4}-\d+$'),
  kev_date_added date,
  kev_ransomware boolean,
  epss numeric check (epss between 0 and 1),
  epss_percentile numeric check (epss_percentile between 0 and 1),
  -- First time the Exploit-DB or PoC-in-GitHub index listed the CVE. Shown
  -- as a yes/no "public exploit code exists" signal only; never cleared.
  public_exploit_seen_at timestamptz,
  intel_refreshed_at timestamptz,
  created_at timestamptz not null default now(),
  unique (threat_id, cve_id)
);

create index if not exists threat_cves_cve_idx on public.threat_cves (cve_id);

create table if not exists public.threat_versions (
  id uuid primary key default gen_random_uuid(),
  threat_id uuid not null references public.threats (id) on delete cascade,
  version integer not null check (version >= 1),
  snapshot jsonb not null,
  published_by uuid references auth.users (id) on delete set null,
  published_at timestamptz not null default now(),
  change_note text check (length(change_note) <= 500),
  unique (threat_id, version)
);

create table if not exists public.threat_match_rules (
  id uuid primary key default gen_random_uuid(),
  threat_id uuid not null references public.threats (id) on delete cascade,
  rule jsonb not null,
  position integer not null default 0,
  created_at timestamptz not null default now()
);

create index if not exists threat_match_rules_threat_idx on public.threat_match_rules (threat_id, position);

create table if not exists public.threat_safe_checks (
  id uuid primary key default gen_random_uuid(),
  threat_id uuid not null references public.threats (id) on delete cascade,
  check_key text not null check (check_key ~ '^[a-z0-9][a-z0-9._-]{0,99}$'),
  position integer not null default 0,
  created_at timestamptz not null default now()
);

create index if not exists threat_safe_checks_threat_idx on public.threat_safe_checks (threat_id, position);

create table if not exists public.threat_guidance (
  id uuid primary key default gen_random_uuid(),
  threat_id uuid not null references public.threats (id) on delete cascade,
  kind text not null check (kind in ('fix', 'after_patch')),
  position integer not null default 0,
  text text not null check (length(text) between 1 and 1000),
  link_url text check (link_url ~ '^https://' and length(link_url) <= 500),
  created_at timestamptz not null default now()
);

create index if not exists threat_guidance_threat_idx on public.threat_guidance (threat_id, kind, position);

create table if not exists public.threat_sources (
  id uuid primary key default gen_random_uuid(),
  threat_id uuid not null references public.threats (id) on delete cascade,
  kind text not null check (kind in ('vendor', 'cisa', 'ncsc', 'nvd', 'blog')),
  url text not null check (url ~ '^https://' and length(url) <= 500),
  title text not null check (length(title) between 1 and 200),
  retrieved_at date,
  created_at timestamptz not null default now()
);

create index if not exists threat_sources_threat_idx on public.threat_sources (threat_id);

-- A published snapshot never changes: a new version is a new row.
create or replace function public.threat_versions_immutable()
returns trigger
language plpgsql
as $$
begin
  raise exception 'threat_versions rows are immutable: publish a new version instead';
end;
$$;

drop trigger if exists threat_versions_no_update on public.threat_versions;
create trigger threat_versions_no_update
  before update on public.threat_versions
  for each row execute function public.threat_versions_immutable();

-- Is this threat on the board? Read by the child tables' policies. SECURITY
-- DEFINER with a pinned search_path, as 047 does, so a child policy never
-- evaluates threats' own policy inline.
create or replace function public.threat_is_published(t uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (select 1 from public.threats where id = t and status = 'published');
$$;

revoke all on function public.threat_is_published(uuid) from public;
grant execute on function public.threat_is_published(uuid) to authenticated, service_role;

alter table public.threats enable row level security;
alter table public.threat_cves enable row level security;
alter table public.threat_versions enable row level security;
alter table public.threat_match_rules enable row level security;
alter table public.threat_safe_checks enable row level security;
alter table public.threat_guidance enable row level security;
alter table public.threat_sources enable row level security;

drop policy if exists "Signed-in users can view published threats" on public.threats;
create policy "Signed-in users can view published threats"
  on public.threats for select to authenticated
  using (status = 'published');

drop policy if exists "Signed-in users can view published threat CVEs" on public.threat_cves;
create policy "Signed-in users can view published threat CVEs"
  on public.threat_cves for select to authenticated
  using (public.threat_is_published(threat_id));

drop policy if exists "Signed-in users can view published threat versions" on public.threat_versions;
create policy "Signed-in users can view published threat versions"
  on public.threat_versions for select to authenticated
  using (public.threat_is_published(threat_id));

drop policy if exists "Signed-in users can view published threat guidance" on public.threat_guidance;
create policy "Signed-in users can view published threat guidance"
  on public.threat_guidance for select to authenticated
  using (public.threat_is_published(threat_id));

drop policy if exists "Signed-in users can view published threat sources" on public.threat_sources;
create policy "Signed-in users can view published threat sources"
  on public.threat_sources for select to authenticated
  using (public.threat_is_published(threat_id));

-- threat_match_rules and threat_safe_checks: no policy, service-role only.
-- No insert/update/delete policy on any table: writes go through
-- /api/admin/threats/** and src/scripts/check-emerging-threats.ts.
