-- Migration 206: which browser each sign-in came from, so its owner can be told
-- about one we don't recognise (src/lib/signInChecks.ts).
--
-- One row a sign-in. browser_hash is a hash of the person and a random value our
-- site keeps in their browser; null when the sign-in never opened our site.
-- session_id isn't a foreign key: a sign-in goes when they sign out, and its
-- browser is still one they have used.
--
-- Read and written by the server only: no policy, so row level security refuses
-- everyone else.
--
-- Idempotent: safe to re-run.

create table if not exists public.sign_in_checks (
  session_id uuid primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  browser_hash text check (browser_hash ~ '^[0-9a-f]{64}$'),
  seen_at timestamptz not null default now()
);
create index if not exists sign_in_checks_user_idx on public.sign_in_checks (user_id, browser_hash);
create index if not exists sign_in_checks_seen_idx on public.sign_in_checks (seen_at);

alter table public.sign_in_checks enable row level security;
revoke all on public.sign_in_checks from anon, authenticated;
grant all on public.sign_in_checks to service_role;

-- Sign-ins that haven't opened our site half an hour on. Only for someone whose
-- browsers we have begun to know, and only since then: the sign-ins from before
-- this migration aren't new. "stopped" is one that hasn't passed the person's
-- second step.
create or replace function public.unchecked_sign_ins()
returns table (session_id uuid, user_id uuid, signed_in timestamptz, user_agent text, stopped boolean)
language sql
stable
security definer
set search_path = ''
as $$
  select s.id, s.user_id, s.created_at, s.user_agent::text,
    coalesce(s.aal::text, '') <> 'aal2' and exists (select 1 from auth.mfa_factors f where f.user_id = s.user_id and f.status = 'verified')
  from auth.sessions s
  join (select c.user_id, min(c.seen_at) as since from public.sign_in_checks c group by c.user_id) known on known.user_id = s.user_id
  where s.created_at > known.since
    and s.created_at < now() - interval '30 minutes'
    and not exists (select 1 from public.sign_in_checks c where c.session_id = s.id)
  order by s.created_at
  limit 200;
$$;
revoke execute on function public.unchecked_sign_ins() from public, anon, authenticated;
grant execute on function public.unchecked_sign_ins() to service_role;
