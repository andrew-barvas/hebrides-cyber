-- Migration 192: files attached to a finding (SC-27, src/lib/findingFiles.ts,
-- docs/FINDING-WORKFLOW.md section 5).
--
-- Keyed like finding_comments (091): (owner, target_host, check_id), so a file
-- holds across scans. The file itself is in the private bucket `finding-files`,
-- made on first use and sealed with a key of its own. key_sealed is that key,
-- sealed by the app (AES-256-GCM, CREDENTIALS_ENC_KEY); the check below refuses
-- anything else.
--
-- Service-role only: read and written through /api/findings/files. RLS on, no
-- policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.finding_files (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  target_host text not null,
  check_id text not null,
  name text not null check (char_length(name) between 1 and 120),
  content_type text not null check (content_type in ('image/jpeg', 'application/pdf', 'text/plain; charset=utf-8')),
  size_bytes integer not null check (size_bytes between 1 and 2097152),
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  object_key text not null unique,
  key_sealed text not null check (key_sealed like 'enc:v1:%'),
  added_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now()
);

create index if not exists finding_files_finding_idx on public.finding_files (owner, target_host, check_id, created_at);

alter table public.finding_files enable row level security;

-- No policies on purpose: service-role only.
