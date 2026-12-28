-- Migration 165: Threat Watch stage alerts and shorter deadlines.
--
--   threat_changes.kind   may now also be a stage a flaw has reached:
--                           exploit_public  code that exploits it is public
--                           exploited       CISA lists it as used in attacks
--                           ransomware      CISA ties it to ransomware
--                         (src/lib/threatWatch/changeAlerts.ts)
--
-- Idempotent: safe to re-run.

alter table public.threat_changes drop constraint if exists threat_changes_kind_check;
alter table public.threat_changes add constraint threat_changes_kind_check check (kind in ('likelihood', 'fix_advice', 'exploit_public', 'exploited', 'ransomware'));
