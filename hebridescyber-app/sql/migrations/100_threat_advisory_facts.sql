-- Migration 100: what each vendor advisory says about a CVE (E-83,
-- docs/THREAT-WATCH.md §20.10).
--
-- One row per CVE and feed, refreshed while the advisory is in the job's
-- window. For the curator: the score and vector, whether the vendor says it is
-- exploited, the affected products, and the updates that fix it.
--
-- A table of its own, not columns on threat_cves: signed-in users can read
-- threat_cves rows for published threats, and RLS can't hide a column. This
-- one has no policy, so only the service role reads or writes it. A customer
-- sees a value only after a curator writes it into a draft and publishes it.
--
-- No vendor description or FAQ text is stored, and no link but the advisory's.
-- Holds no customer data, so erasure doesn't touch it.
--
-- Idempotent — safe to re-run.

create table if not exists public.threat_advisory_facts (
  id uuid primary key default gen_random_uuid(),
  cve_id text not null check (cve_id ~ '^CVE-\d{4}-\d+$'),
  feed text not null check (feed in ('msrc', 'oracle', 'ncsc')),
  advisory_url text not null check (advisory_url ~ '^https://' and length(advisory_url) <= 500),
  advisory_title text not null check (length(advisory_title) between 1 and 200),
  product text check (length(product) <= 200),
  -- Why it was worth a draft (§20.3).
  signal text not null check (signal in ('exploited', 'critical', 'likely', 'vendor_alert', 'ncsc_alert')),
  score numeric(3, 1) check (score between 0 and 10),
  vector text check (length(vector) <= 200),
  exploited boolean not null default false,
  -- Null: the feed doesn't say.
  publicly_disclosed boolean,
  exploitability text check (exploitability in ('detected', 'more_likely', 'less_likely', 'unlikely')),
  cwes text[] not null default '{}',
  -- Product names, capped; affected_total is how many the advisory lists.
  affected text[] not null default '{}',
  affected_total integer not null default 0 check (affected_total >= 0),
  -- [{ kb, build, restart, products }]
  fixes jsonb not null default '[]'::jsonb check (jsonb_typeof(fixes) = 'array'),
  disclosed_at date,
  revised_at timestamptz,
  retrieved_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  unique (cve_id, feed)
);

alter table public.threat_advisory_facts enable row level security;
-- No policy: service role only.
