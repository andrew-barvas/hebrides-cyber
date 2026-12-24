-- Migration 113: how an Exploit engagement's sensitive parts are handled
-- (src/lib/engagementHandling.ts).
--
--   engagements.approved_by / approved_at
--       who moved it to `authorised`, next to created_by.
--   engagements.details_changed_by
--       the admin who last changed its details, scope, contacts or windows (null:
--       nobody since it was created). With EXPLOIT_SECOND_APPROVER=true that
--       person can't be the one who authorises it.
--   engagements.evidence_retention_days / evidence_deleted_at
--       how long evidence is kept after the engagement ends, and when it was last
--       deleted. The default matches how long scan results are kept.
--   engagement_secrets
--       sign-in details the customer hands over for the test, and passwords or
--       keys found during it. Sealed by the app (AES-256-GCM, CREDENTIALS_ENC_KEY)
--       and never stored readable: the check below refuses anything else. When the
--       engagement ends the sealed values are erased and the row stays, so there
--       is a record that they were.
--
-- Service-role only in both directions, as 106. RLS on, no policies.
--
-- Idempotent — safe to re-run.

alter table public.engagements add column if not exists approved_by uuid;
alter table public.engagements add column if not exists approved_at timestamptz;
alter table public.engagements add column if not exists details_changed_by uuid;
alter table public.engagements add column if not exists evidence_retention_days integer not null default 365;
alter table public.engagements add column if not exists evidence_deleted_at timestamptz;
alter table public.engagements drop constraint if exists engagements_evidence_retention_check;
alter table public.engagements add constraint engagements_evidence_retention_check check (evidence_retention_days between 30 and 730);

create table if not exists public.engagement_secrets (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  kind text not null check (kind in ('for_testing', 'found')),
  host text not null check (length(host) <= 253),
  label text not null check (length(label) between 1 and 200),
  username_sealed text check (username_sealed like 'enc:v1:%'),
  secret_sealed text check (secret_sealed like 'enc:v1:%'),
  created_by uuid references auth.users (id) on delete set null,
  created_at timestamptz not null default now(),
  erased_at timestamptz,
  -- Sealed until it is erased, and nothing left once it is.
  check ((erased_at is null) = (secret_sealed is not null)),
  check (erased_at is null or username_sealed is null)
);

create index if not exists engagement_secrets_engagement_idx on public.engagement_secrets (engagement_id, created_at);
create index if not exists engagement_secrets_live_idx on public.engagement_secrets (engagement_id) where erased_at is null;

alter table public.engagement_secrets enable row level security;

-- No policies on purpose: service-role only.
