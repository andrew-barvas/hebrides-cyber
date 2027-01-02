-- Migration 211: what a company tells us about its Cyber Essentials assessment
-- beyond the yes/no answers in ce_self_assessment (061). One row per account.
--
--   cloud_services           [{name, mfa}] as src/lib/ceCloudServices.ts checks it.
--                            Every cloud service is in scope under the April 2026
--                            rules, and one without MFA fails the assessment.
--   certificate_expires_on   when the certificate they hold runs out, if any
--   renewal_notice           which email about that date has gone: "early" (60
--                            days before), "soon" (14 days) or "ended". Cleared
--                            when the date changes.
--
-- Written only by /api/account/ce-profile and src/lib/ceRenewalReminders.ts
-- (service role). An owner can read their own.
--
-- Idempotent: safe to re-run.

create table if not exists public.ce_profiles (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null unique references auth.users (id) on delete cascade,
  cloud_services jsonb not null default '[]'::jsonb check (jsonb_typeof(cloud_services) = 'array'),
  certificate_expires_on date,
  renewal_notice text check (renewal_notice in ('early', 'soon', 'ended')),
  updated_at timestamptz not null default now()
);

-- The daily job looks only at accounts that gave a date.
create index if not exists ce_profiles_expiry_idx on public.ce_profiles (certificate_expires_on) where certificate_expires_on is not null;

alter table public.ce_profiles enable row level security;

drop policy if exists "Users can view their own ce profile" on public.ce_profiles;
create policy "Users can view their own ce profile" on public.ce_profiles for select to authenticated using (auth.uid() = owner);

drop policy if exists "Two-step sign-in must be complete" on public.ce_profiles;
create policy "Two-step sign-in must be complete"
  on public.ce_profiles as restrictive for all to authenticated
  using ((select public.session_meets_two_factor()))
  with check ((select public.session_meets_two_factor()));

-- No insert, update or delete policy: writes are service-role only.
