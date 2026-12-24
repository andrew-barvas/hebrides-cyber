-- Migration 094: Threat Watch alerting, webhook queue and API scopes (E-80
-- phase 3, docs/THREAT-WATCH.md §4.4, §7, §8, §9).
--
--   threat_alert_routes   per-account alert routing (§8.2): which channels
--                         each route uses, extra recipients from the team,
--                         and the escalation timings (§8.4). No row means the
--                         defaults, so nothing needs setting up.
--   threat_alerts         the dedupe ledger (§8.3): one row per (owner,
--                         threat, asset, verdict level). A Possibly → Exposed
--                         upgrade adds a second row, so it alerts again.
--                         channels_sent records each channel that delivered,
--                         so a failed channel is retried and a delivered one
--                         never repeats; notified_at is stamped once every
--                         channel the route needs has delivered. A resolved
--                         exposure's rows are deleted, so a reopen alerts again.
--   webhook_deliveries    the signed-webhook queue (§7.3): one row per
--                         (webhook, event), unique, so an event is never
--                         queued twice for the same endpoint. The worker
--                         retries with backoff (1 min, 5 min, 30 min, 2 h,
--                         12 h), then marks the row dead.
--   webhooks.events       which events a webhook receives. The default
--                         {scan.completed} keeps existing webhooks unchanged.
--   api_keys.scopes       what a key may do (§7.1). Existing keys get today's
--                         behaviour plus read-only threats.
--   audit_logs.owner      the account an audit event belongs to, so the
--                         account's own export (§9) can filter on it. Engine
--                         events have no actor, so the actor can't stand in.
--   threat_watch_runs.watermark_id
--                         the alert job reads threat_exposure_events by id
--                         after this watermark.
--
-- RLS (§6.4): the three new tables are readable by the account owner only
-- (owner = auth.uid()); every write is server-side with the service role.
-- No secrets are stored in them: a delivery row holds the event body, and the
-- signing secret stays on the webhook row.
--
-- Idempotent — safe to re-run.

-- ---------------------------------------------------------------------------
-- threat_alert_routes
-- ---------------------------------------------------------------------------
create table if not exists public.threat_alert_routes (
  owner uuid primary key references auth.users (id) on delete cascade,
  -- { urgent: {email, slack, teams, webhooks, siem}, exposed: {...},
  --   possibly: {...} }, validated by src/lib/threatWatch/alertRouting.ts.
  -- Absent keys take the §8.2 defaults.
  channels jsonb not null default '{}'::jsonb check (jsonb_typeof(channels) = 'object' and octet_length(channels::text) <= 4096),
  -- Team members (user ids) who also get the email alerts.
  extra_recipients uuid[] not null default '{}' check (cardinality(extra_recipients) <= 20),
  escalate_first_hours integer not null default 24 check (escalate_first_hours between 1 and 720),
  escalate_second_hours integer not null default 168 check (escalate_second_hours between 2 and 2160),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users (id) on delete set null,
  constraint threat_alert_routes_escalation_order check (escalate_second_hours > escalate_first_hours)
);

-- ---------------------------------------------------------------------------
-- threat_alerts (the dedupe ledger)
-- ---------------------------------------------------------------------------
create table if not exists public.threat_alerts (
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  threat_id uuid not null references public.threats (id) on delete cascade,
  asset_id uuid not null references public.threat_assets (id) on delete cascade,
  exposure_id uuid not null references public.threat_exposures (id) on delete cascade,
  -- 1 = Possibly exposed, 2 = Exposed.
  verdict_rank smallint not null check (verdict_rank in (1, 2)),
  route text not null check (route in ('urgent', 'exposed', 'possibly')),
  channels_sent text[] not null default '{}',
  attempts integer not null default 0,
  last_error text check (length(last_error) <= 1000),
  created_at timestamptz not null default now(),
  notified_at timestamptz,
  -- Set when the job stops retrying (too many failed attempts, or too old).
  gave_up_at timestamptz,
  escalated_first_at timestamptz,
  escalated_second_at timestamptz,
  unique (owner, threat_id, asset_id, verdict_rank)
);

create index if not exists threat_alerts_unsent_idx on public.threat_alerts (owner) where notified_at is null and gave_up_at is null;
create index if not exists threat_alerts_exposure_idx on public.threat_alerts (exposure_id);
create index if not exists threat_alerts_escalation_idx on public.threat_alerts (notified_at)
  where route = 'urgent' and escalated_second_at is null and notified_at is not null;

-- ---------------------------------------------------------------------------
-- webhooks.events and webhook_deliveries
-- ---------------------------------------------------------------------------
alter table public.webhooks
  add column if not exists events text[] not null default '{scan.completed}';

alter table public.webhooks drop constraint if exists webhooks_events_check;
alter table public.webhooks
  add constraint webhooks_events_check check (
    cardinality(events) between 1 and 10
    and events <@ array['scan.completed', 'threat.exposure.opened', 'threat.exposure.changed', 'threat.exposure.resolved']::text[]
  );

create table if not exists public.webhook_deliveries (
  -- Sent as hc-delivery-id.
  id uuid primary key default gen_random_uuid(),
  owner uuid not null references auth.users (id) on delete cascade,
  webhook_id uuid not null references public.webhooks (id) on delete cascade,
  -- Sent as hc-event-id: the same for every endpoint and every attempt.
  event_id text not null check (event_id ~ '^evt_[a-z0-9]{8,64}$'),
  event_type text not null check (event_type ~ '^[a-z_.]{3,60}$'),
  payload jsonb not null check (octet_length(payload::text) <= 65536),
  status text not null default 'pending' check (status in ('pending', 'delivering', 'succeeded', 'dead')),
  -- Attempts made so far.
  attempt integer not null default 0 check (attempt >= 0),
  next_attempt_at timestamptz not null default now(),
  response_code integer,
  error text check (length(error) <= 500),
  duration_ms integer,
  claimed_by text check (length(claimed_by) <= 100),
  claimed_at timestamptz,
  delivered_at timestamptz,
  redelivered_at timestamptz,
  created_at timestamptz not null default now(),
  unique (webhook_id, event_id)
);

create index if not exists webhook_deliveries_due_idx on public.webhook_deliveries (status, next_attempt_at);
create index if not exists webhook_deliveries_owner_idx on public.webhook_deliveries (owner, created_at desc);

-- claim_webhook_deliveries(): atomically take up to p_limit due deliveries
-- (and any left 'delivering' for over 10 minutes by a run that died), mark
-- them delivering and return them. SKIP LOCKED lets two workers run side by
-- side without sending the same delivery twice.
create or replace function public.claim_webhook_deliveries(p_worker text, p_limit integer)
returns setof public.webhook_deliveries
language plpgsql
as $$
begin
  return query
    update public.webhook_deliveries d
    set status = 'delivering', claimed_at = now(), claimed_by = left(p_worker, 100)
    where d.id in (
      select q.id from public.webhook_deliveries q
      where (q.status = 'pending' and q.next_attempt_at <= now())
         or (q.status = 'delivering' and q.claimed_at < now() - interval '10 minutes')
      order by q.next_attempt_at
      for update skip locked
      limit greatest(1, least(p_limit, 200))
    )
    returning d.*;
end;
$$;

revoke all on function public.claim_webhook_deliveries(text, integer) from public;
revoke all on function public.claim_webhook_deliveries(text, integer) from anon, authenticated;
grant execute on function public.claim_webhook_deliveries(text, integer) to service_role;

-- ---------------------------------------------------------------------------
-- api_keys.scopes
-- ---------------------------------------------------------------------------
alter table public.api_keys
  add column if not exists scopes text[] not null default '{scans:read,scans:write,findings:read,threats:read}';

alter table public.api_keys drop constraint if exists api_keys_scopes_check;
alter table public.api_keys
  add constraint api_keys_scopes_check check (
    cardinality(scopes) between 1 and 10
    and scopes <@ array['scans:read', 'scans:write', 'findings:read', 'threats:read', 'threats:write']::text[]
  );

-- ---------------------------------------------------------------------------
-- audit_logs.owner and the alert watermark
-- ---------------------------------------------------------------------------
alter table public.audit_logs
  add column if not exists owner uuid;

create index if not exists audit_logs_owner_idx on public.audit_logs (owner, created_at desc) where owner is not null;

alter table public.threat_watch_runs
  add column if not exists watermark_id bigint;

-- ---------------------------------------------------------------------------
-- RLS: owner read only (§6.4)
-- ---------------------------------------------------------------------------
alter table public.threat_alert_routes enable row level security;
alter table public.threat_alerts enable row level security;
alter table public.webhook_deliveries enable row level security;

drop policy if exists "Owner can view threat alert routes" on public.threat_alert_routes;
create policy "Owner can view threat alert routes"
  on public.threat_alert_routes for select to authenticated
  using (auth.uid() = owner);

drop policy if exists "Owner can view threat alerts" on public.threat_alerts;
create policy "Owner can view threat alerts"
  on public.threat_alerts for select to authenticated
  using (auth.uid() = owner);

drop policy if exists "Owner can view webhook deliveries" on public.webhook_deliveries;
create policy "Owner can view webhook deliveries"
  on public.webhook_deliveries for select to authenticated
  using (auth.uid() = owner);
