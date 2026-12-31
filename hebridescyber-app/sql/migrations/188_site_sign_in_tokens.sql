-- Migration 188: more ways for a scan to sign in to a site (SC-31).
--
-- target_auth_credentials held a session cookie or a Basic Auth password. It can
-- now also hold an access token or API key ("bearer", sent in header_name, or as
-- "Authorization: Bearer" when that is null), or OAuth2 client credentials
-- ("oauth2"), which each scan swaps for a token.
--
-- token_value and oauth_client_secret are stored encrypted (enc:v1:...,
-- credentialEncryption.ts), like the other secrets here, and written only by
-- src/pages/api/account/target-auth.ts (service role). Browser code only ever
-- asks for auth_type and token_expires_at.
--
-- Idempotent: safe to re-run.

alter table public.target_auth_credentials add column if not exists token_value text;
alter table public.target_auth_credentials add column if not exists header_name text;
alter table public.target_auth_credentials add column if not exists token_expires_at timestamptz;
alter table public.target_auth_credentials add column if not exists oauth_token_url text;
alter table public.target_auth_credentials add column if not exists oauth_client_id text;
alter table public.target_auth_credentials add column if not exists oauth_client_secret text;
alter table public.target_auth_credentials add column if not exists oauth_scope text;
alter table public.target_auth_credentials add column if not exists oauth_audience text;
alter table public.target_auth_credentials add column if not exists oauth_client_auth text;

alter table public.target_auth_credentials drop constraint if exists target_auth_credentials_auth_type_check;
alter table public.target_auth_credentials add constraint target_auth_credentials_auth_type_check
  check (auth_type in ('cookie', 'basic', 'bearer', 'oauth2'));
alter table public.target_auth_credentials drop constraint if exists target_auth_credentials_oauth_client_auth_check;
alter table public.target_auth_credentials add constraint target_auth_credentials_oauth_client_auth_check
  check (oauth_client_auth is null or oauth_client_auth in ('basic', 'body'));
