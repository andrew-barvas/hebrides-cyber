-- Migration 220: letting a colleague see how to fix the penetration-test finding
-- they were given (src/lib/givenFindings.ts, docs/WORK-LIST.md).
--
-- It holds who the account owner agreed may see it, not a yes or no: they see it
-- only while they are also the person it is given to, so giving it to somebody
-- else ends it. Nobody has been agreed to for the findings already given out.
--
-- engagement_finding_work (118) is service-role only, and stays so.
--
-- Idempotent — safe to re-run.

alter table public.engagement_finding_work add column if not exists details_shared_with uuid references auth.users (id) on delete set null;
