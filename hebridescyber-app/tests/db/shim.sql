-- Minimal Supabase shim so the app's migrations apply to a plain Postgres.
-- Mirrors what a real Supabase project provides before any migration runs:
-- the three API roles, the auth schema (auth.users, auth.uid(), auth.role(),
-- auth.jwt()) and the default privileges PostgREST relies on. Table RLS, not
-- GRANTs, is what the tests then exercise, exactly as on Supabase.

do $$
begin
  -- Postgres roles are cluster-global, so two test databases created in
  -- parallel race between an `if not exists` check and the create and the
  -- loser hits a raw unique_violation on pg_authid (not always the friendly
  -- duplicate_object). Create optimistically and swallow "already there".
  begin create role anon nologin noinherit; exception when duplicate_object or unique_violation then null; end;
  begin create role authenticated nologin noinherit; exception when duplicate_object or unique_violation then null; end;
  begin create role service_role nologin noinherit bypassrls; exception when duplicate_object or unique_violation then null; end;
end $$;

create schema if not exists auth;
create schema if not exists extensions;

create table if not exists auth.users (
  id uuid primary key default gen_random_uuid(),
  email text unique,
  raw_user_meta_data jsonb not null default '{}',
  last_sign_in_at timestamptz,
  created_at timestamptz not null default now()
);

-- Second factors, as Supabase Auth keeps them (the columns the rules read).
create table if not exists auth.mfa_factors (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  factor_type text not null default 'totp',
  status text not null check (status in ('unverified', 'verified'))
);

-- Sign-ins, as Supabase Auth keeps them (the columns migration 146 reads).
-- refreshed_at really is without a time zone, in UTC.
create table if not exists auth.sessions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz default now(),
  refreshed_at timestamp,
  not_after timestamptz,
  user_agent text,
  aal text
);

-- Same definitions Supabase ships: claims come from the request GUCs that
-- PostgREST sets per request.
create or replace function auth.uid() returns uuid
language sql stable as $$
  select coalesce(
    nullif(current_setting('request.jwt.claim.sub', true), ''),
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub')
  )::uuid
$$;

create or replace function auth.role() returns text
language sql stable as $$
  select coalesce(
    nullif(current_setting('request.jwt.claim.role', true), ''),
    (nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role')
  )::text
$$;

create or replace function auth.jwt() returns jsonb
language sql stable as $$
  select coalesce(
    nullif(current_setting('request.jwt.claims', true), ''),
    '{}'
  )::jsonb
$$;

grant usage on schema public, auth, extensions to anon, authenticated, service_role;
grant execute on function auth.uid(), auth.role(), auth.jwt() to anon, authenticated, service_role;

-- Supabase's default privileges: every object created in public by the
-- migration role is reachable by the API roles (RLS then gates the rows).
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;
