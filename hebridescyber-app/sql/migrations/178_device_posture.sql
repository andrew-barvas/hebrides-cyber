-- Migration 178: what a device's agent says about its protections.
--
--   agent_devices.posture       the last report's security settings, disk space,
--                               waiting restart and open ports
--                               (src/lib/deviceAgent/posture.ts). null until an
--                               agent new enough to send them reports.
--   agent_devices.posture_told  the problems its owner knows about, as sorted
--                               ids with commas between
--                               (src/lib/deviceAgent/postureAlerts.ts). null
--                               until the first report has been looked at.
--
-- Idempotent: safe to re-run.

alter table public.agent_devices add column if not exists posture jsonb;
alter table public.agent_devices add column if not exists posture_told text;
