-- Migration 140: how a flaw's likelihood of being attacked has moved
-- (src/lib/threatWatch/likelihood.ts).
--
-- One row a CVE. `points` is [["2026-12-25", 0.34], ...], the days FIRST's EPSS
-- score moved by a whole percentage point or more, newest last, at most 60: the
-- table's size follows the number of CVEs we follow, not time.
--
-- Public facts, but service-role only like the feed tables beside it (110): only
-- our own pages read it. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.cve_likelihood (
  id uuid primary key default gen_random_uuid(),
  cve_id text not null unique check (cve_id ~ '^CVE-\d{4}-\d+$'),
  points jsonb not null default '[]'::jsonb check (jsonb_typeof(points) = 'array' and jsonb_array_length(points) <= 60),
  updated_at timestamptz not null default now()
);

alter table public.cve_likelihood enable row level security;

-- No policies on purpose: service-role only.
