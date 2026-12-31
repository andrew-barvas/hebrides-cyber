-- Migration 201: also email a Threat Watch alert to the person the asset
-- register names as responsible for the asset (src/lib/threatWatch/
-- alertResponsible.ts). Off until the account owner turns it on.
--
-- threat_alert_routes keeps its owner-only policy. Who was emailed is kept in
-- threat_alerts.channels_sent, beside the channels, so a retry never repeats one.
--
-- Idempotent: safe to re-run.

alter table public.threat_alert_routes add column if not exists email_responsible boolean not null default false;
