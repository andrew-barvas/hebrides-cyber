-- Migration 196: which CVEs a finding from an Exploit engagement is about.
--
-- Threat Watch keys what it knows by CVE and system. A test finding had no CVE of
-- its own, only text that might name one, so neither product could tell that the
-- other had seen the same flaw on the same system (src/lib/engagementThreats.ts).
--
-- Existing findings keep an empty list: reading CVEs out of what a person already
-- confirmed would put words in their mouth. A tester adds them, or they are read
-- from the text when a result is brought in as a draft.
--
-- Written only by the service role, like the rest of engagement_findings (111).
-- Idempotent: safe to re-run.

alter table public.engagement_findings add column if not exists cve_ids text[] not null default '{}';

alter table public.engagement_findings drop constraint if exists engagement_findings_cve_ids_check;
alter table public.engagement_findings add constraint engagement_findings_cve_ids_check
  check (cardinality(cve_ids) <= 20 and (cardinality(cve_ids) = 0 or array_to_string(cve_ids, ' ', 'null') ~ '^CVE-[0-9]{4}-[0-9]{4,}( CVE-[0-9]{4}-[0-9]{4,})*$'));

create index if not exists engagement_findings_cve_ids_idx on public.engagement_findings using gin (cve_ids);
