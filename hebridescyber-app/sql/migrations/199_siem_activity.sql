-- Migration 199: an account's activity log, sent to its own monitoring system.
--
--   siem_integrations.activity_from    when the owner turned it on, and where
--                                      it starts. Null is off, as it is until
--                                      they do: the log names people.
--   siem_integrations.activity_cursor  the last event their system accepted.
--   siem_integrations.failing_since    when sending began to fail.
--
-- The server alone reads and changes a connection, through
-- /api/account/siem-integration, so the browser's own access goes.
--
-- Idempotent: safe to re-run.

alter table public.siem_integrations add column if not exists activity_from timestamptz;
alter table public.siem_integrations add column if not exists activity_cursor text;
alter table public.siem_integrations add column if not exists failing_since timestamptz;

create index if not exists siem_integrations_activity_idx
  on public.siem_integrations (id) where enabled and activity_from is not null;

alter table public.siem_integrations enable row level security;
drop policy if exists owner_select on public.siem_integrations;
drop policy if exists owner_insert on public.siem_integrations;
drop policy if exists owner_update on public.siem_integrations;
drop policy if exists owner_delete on public.siem_integrations;
revoke all on public.siem_integrations from anon, authenticated;
