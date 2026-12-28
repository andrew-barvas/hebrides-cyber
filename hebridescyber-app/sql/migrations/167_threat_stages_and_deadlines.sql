-- Migration 167: Threat Watch stage alerts and shorter deadlines.
--
--   threat_changes.kind   may now also be a stage a flaw has reached:
--                           exploit_public  code that exploits it is public
--                           exploited       CISA lists it as used in attacks
--                           ransomware      CISA ties it to ransomware
--                         (src/lib/threatWatch/changeAlerts.ts)
--   sla_policies.threat_important_days   days to fix a threat on an asset
--                         marked high importance. Null: the usual deadline.
--                         Never over 14, so it can only bring one forward
--                         (src/lib/threatWatch/timeline.ts dueAt)
--
-- Idempotent: safe to re-run.

alter table public.threat_changes drop constraint if exists threat_changes_kind_check;
alter table public.threat_changes add constraint threat_changes_kind_check check (kind in ('likelihood', 'fix_advice', 'exploit_public', 'exploited', 'ransomware'));

alter table public.sla_policies add column if not exists threat_important_days integer;
alter table public.sla_policies drop constraint if exists sla_policies_threat_important_days_check;
alter table public.sla_policies add constraint sla_policies_threat_important_days_check check (threat_important_days between 1 and 14);
