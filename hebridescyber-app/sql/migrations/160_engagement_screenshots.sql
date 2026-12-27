-- Migration 160: screenshots as evidence on an engagement's findings
-- (src/lib/engagementScreenshots.ts, docs/ARCHITECTURE-NOTES.md "Engagement progress").
--
-- The picture is a file in the private bucket `engagement-screenshots`, sealed
-- with a key of its own. key_sealed is that key, sealed by the app
-- (AES-256-GCM, CREDENTIALS_ENC_KEY); the check below refuses anything else.
-- Deleting one erases the key and the caption with the file. The row stays, with
-- the picture's SHA-256, so there is a record that it was there.
--
-- Service-role only: read through the engagement routes. RLS on, no policies.
--
-- Idempotent: safe to re-run.

create table if not exists public.engagement_screenshots (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  finding_id uuid not null references public.engagement_findings (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  caption text not null check (length(caption) <= 200),
  object_key text not null unique,
  key_sealed text check (key_sealed like 'enc:v1:%'),
  sha256 text not null check (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes integer not null check (size_bytes between 1 and 1048576),
  width integer not null check (width between 1 and 2000),
  height integer not null check (height between 1 and 2000),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  deleted_at timestamptz,
  -- Sealed until it is deleted, and nothing left to open or read once it is.
  check ((deleted_at is null) = (key_sealed is not null)),
  check (deleted_at is null or caption = '')
);

create index if not exists engagement_screenshots_engagement_idx on public.engagement_screenshots (engagement_id, created_at);
create index if not exists engagement_screenshots_finding_idx on public.engagement_screenshots (finding_id);
create index if not exists engagement_screenshots_owner_idx on public.engagement_screenshots (owner);

alter table public.engagement_screenshots enable row level security;

-- No policies on purpose: service-role only.
