-- Migration 106: domain ownership verification expires (audit task
-- SC-01). A verification used to last for ever: a domain that was sold, or
-- whose DNS record was taken down, stayed "verified" and kept being scanned.
-- Now a verification is good until expires_at. A daily job
-- (src/scripts/reverify-domains.ts) re-checks the DNS record or file in the
-- last 14 days and, if it's still there, extends expires_at by 90 days; if not,
-- it emails the owner 14 and 3 days before, and on the day it lapses.
--
--   expires_at           - when the verification stops counting (NULL: written
--                          before this migration and not yet backfilled; still
--                          counts, and the daily job sets it)
--   last_checked_at      - the daily job's last live re-check
--   expiry_notice_stage  - the latest notice sent: t14, t3 or expired
--
-- Additive only. Existing verified rows get 30 days, so the first re-checks
-- start in 16 days rather than all at once today. Idempotent: the backfill
-- only touches rows with no expiry.

ALTER TABLE public.verifications ADD COLUMN IF NOT EXISTS expires_at timestamptz;
ALTER TABLE public.verifications ADD COLUMN IF NOT EXISTS last_checked_at timestamptz;
ALTER TABLE public.verifications ADD COLUMN IF NOT EXISTS expiry_notice_stage text;

ALTER TABLE public.verifications DROP CONSTRAINT IF EXISTS verifications_expiry_notice_stage_check;
ALTER TABLE public.verifications ADD CONSTRAINT verifications_expiry_notice_stage_check
  CHECK (expiry_notice_stage IS NULL OR expiry_notice_stage IN ('t14', 't3', 'expired'));

UPDATE public.verifications
  SET expires_at = now() + interval '30 days'
  WHERE verified_at IS NOT NULL AND expires_at IS NULL;

CREATE INDEX IF NOT EXISTS verifications_expires_at_idx
  ON public.verifications (expires_at)
  WHERE verified_at IS NOT NULL;
