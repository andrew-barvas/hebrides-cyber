-- Migration 127: a switch for each alert about a customer's own sites.
--
--   subscriptions.alerts_off
--       the alerts the account has switched off, by name (src/lib/alertKinds.ts).
--       Empty means every alert is on. Written only by the server, through
--       /api/account/notification-prefs.
--
-- Idempotent: safe to re-run.

alter table public.subscriptions add column if not exists alerts_off text[] not null default '{}';
