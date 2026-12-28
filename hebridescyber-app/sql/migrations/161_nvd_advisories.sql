-- Migration 161: advisories read from NVD (src/lib/threatWatch/nvdFeed.ts).
--
--   feed     may now be 'nvd', which covers many makers
--   vendor   which maker, on rows from NVD. The other feeds are one maker each.
--
-- Idempotent: safe to re-run.

alter table public.threat_advisory_facts drop constraint if exists threat_advisory_facts_feed_check;
alter table public.threat_advisory_facts add constraint threat_advisory_facts_feed_check check (feed in ('msrc', 'oracle', 'ncsc', 'nvd'));
alter table public.threat_advisory_facts add column if not exists vendor text check (length(vendor) <= 80);
