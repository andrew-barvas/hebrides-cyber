-- Migration 173: a client's own logo on their reports (src/lib/clientLogos.ts).
--
--   clients.logo_url  the picture's address in our file storage, under the
--                     account's own folder. Null shows no logo, which is how
--                     every client starts.
--
-- Service-role only, like the rest of the table. Idempotent: safe to re-run.

alter table public.clients
  add column if not exists logo_url text check (logo_url is null or (logo_url like 'https://%' and length(logo_url) <= 500));
