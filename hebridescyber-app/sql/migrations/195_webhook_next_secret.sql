-- Migration 195: replacing a webhook's signing secret without a gap.
--
--   webhooks.next_secret      the secret the webhook will sign with once its
--                             owner switches to it. Nothing real is signed with
--                             it until then, only a test they ask for.
--   webhooks.next_secret_at   when it was made. The two are set and cleared
--                             together.
--
-- Written by src/pages/api/webhooks/secret.ts. Like `secret`, it's kept as it
-- is because it has to be read back to sign with (005_webhooks.sql).
--
-- Idempotent: safe to re-run.

alter table public.webhooks add column if not exists next_secret text;
alter table public.webhooks add column if not exists next_secret_at timestamptz;

alter table public.webhooks drop constraint if exists webhooks_next_secret_check;
alter table public.webhooks
  add constraint webhooks_next_secret_check check ((next_secret is null) = (next_secret_at is null));
