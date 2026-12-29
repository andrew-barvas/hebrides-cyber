-- 177: why a webhook's last delivery failed.
--
-- scan.completed is sent as the scan finishes and has no row in
-- webhook_deliveries, so until now a webhook could be switched off after 20
-- failures with nothing saying what went wrong. Written by the service role
-- only (src/lib/webhookHealth.ts, src/pages/api/webhooks/test.ts); null after a
-- delivery that got through.
alter table public.webhooks add column if not exists last_error text;
alter table public.webhooks drop constraint if exists webhooks_last_error_length;
alter table public.webhooks add constraint webhooks_last_error_length check (last_error is null or char_length(last_error) <= 500);
