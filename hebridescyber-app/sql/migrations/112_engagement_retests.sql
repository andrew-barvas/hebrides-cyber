-- Migration 112: retests and testing letters, for after an Exploit engagement's
-- report is published (src/lib/engagementRetests.ts, engagementLetters.ts).
--
--   engagements.retests_included / retest_days
--       how many retests come with the engagement, and for how many days after
--       the report is published they can be asked for. Set per engagement by an
--       admin, because the contract decides it.
--   engagement_retests
--       the customer asks for chosen findings to be checked again. Asking is
--       also their permission to test those systems again until
--       authorised_until (at most 30 days, as an offensive authorisation), so
--       who gave it, and the words they agreed to, are kept. At most one is open
--       at a time, which also stops two requests both taking the last one left.
--   engagement_retest_items
--       the findings in it, each with its result and the analyst's note. The
--       result is also copied to engagement_report_items, even once the report
--       is acknowledged: a retest is the one thing that may still change it.
--       item_id has no "on delete" on purpose: a report with retests can't have
--       its items replaced, while deleting the engagement still removes it all.
--   engagement_letters
--       a letter the customer can show others: that a test took place, when, on
--       what, and how it ended. `details` is a snapshot, so a letter never
--       changes after it is issued. `code` is stored as it is, not hashed: it
--       opens only what the letter already says, and the PDF must print it again.
--
-- Service-role only in both directions, as 106 and 111. RLS on, no policies.
--
-- Idempotent — safe to re-run.

alter table public.engagements add column if not exists retests_included integer not null default 2;
alter table public.engagements add column if not exists retest_days integer not null default 60;
-- When testing really began and finished, so a letter never gives a planned date
-- that hadn't come. Null for an engagement that moved on before this migration.
alter table public.engagements add column if not exists testing_started_at timestamptz;
alter table public.engagements add column if not exists testing_finished_at timestamptz;
alter table public.engagements drop constraint if exists engagements_retest_terms_check;
alter table public.engagements add constraint engagements_retest_terms_check check (retests_included between 0 and 20 and retest_days between 1 and 365);

create table if not exists public.engagement_retests (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  status text not null default 'requested' check (status in ('requested', 'done', 'declined', 'cancelled')),
  customer_note text not null default '' check (length(customer_note) <= 2000),
  authorised_by_name text not null check (length(authorised_by_name) between 1 and 200),
  authorised_by_role text not null check (length(authorised_by_role) between 1 and 200),
  authorised_text text not null check (length(authorised_text) <= 2000),
  authorised_until timestamptz not null,
  requested_by uuid references auth.users (id) on delete set null,
  requested_at timestamptz not null default now(),
  tested_at timestamptz,
  answer text not null default '' check (length(answer) <= 2000),
  answered_by uuid references auth.users (id) on delete set null,
  answered_at timestamptz,
  check (authorised_until <= requested_at + interval '31 days')
);

create unique index if not exists engagement_retests_one_open_idx on public.engagement_retests (engagement_id) where status = 'requested';
create index if not exists engagement_retests_engagement_idx on public.engagement_retests (engagement_id, requested_at desc);

create table if not exists public.engagement_retest_items (
  retest_id uuid not null references public.engagement_retests (id) on delete cascade,
  item_id uuid not null references public.engagement_report_items (id),
  result text check (result in ('fixed', 'still_present')),
  note text not null default '' check (length(note) <= 4000),
  primary key (retest_id, item_id)
);

create index if not exists engagement_retest_items_item_idx on public.engagement_retest_items (item_id);

create table if not exists public.engagement_letters (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references public.engagements (id) on delete cascade,
  owner uuid not null references auth.users (id) on delete cascade,
  code text not null unique check (code ~ '^[0-9A-Z]{5}(-[0-9A-Z]{5}){3}$'),
  details jsonb not null,
  issued_by uuid references auth.users (id) on delete set null,
  issued_at timestamptz not null default now(),
  withdrawn_at timestamptz,
  withdrawn_by uuid references auth.users (id) on delete set null
);

create index if not exists engagement_letters_engagement_idx on public.engagement_letters (engagement_id, issued_at desc);

alter table public.engagement_retests enable row level security;
alter table public.engagement_retest_items enable row level security;
alter table public.engagement_letters enable row level security;

-- No policies on purpose: service-role only.

-- Records a retest and copies its results to the report, or changes nothing. The
-- row lock makes a cancel, a stop and this take turns, so the report can't say
-- "fixed" from a retest that was cancelled. False when it is no longer `p_from`.
create or replace function public.record_engagement_retest(p_retest_id uuid, p_from text, p_results jsonb, p_by uuid, p_tested_at timestamptz, p_answer text)
returns boolean
language plpgsql
set search_path = public
as $$
declare
  v_status text;
begin
  select status into v_status from engagement_retests where id = p_retest_id for update;
  if v_status is distinct from p_from then
    return false;
  end if;
  update engagement_retest_items i set result = r.result, note = r.note
    from jsonb_to_recordset(p_results) as r (item_id uuid, result text, note text)
    where i.retest_id = p_retest_id and i.item_id = r.item_id;
  -- A finding left without a result fails here (not null), which undoes it all.
  update engagement_report_items i set retest_status = r.result, retested_at = p_tested_at
    from engagement_retest_items r
    where r.retest_id = p_retest_id and i.id = r.item_id;
  update engagement_retests set status = 'done', tested_at = p_tested_at, answer = p_answer, answered_by = p_by, answered_at = now()
    where id = p_retest_id;
  return true;
end;
$$;

revoke all on function public.record_engagement_retest(uuid, text, jsonb, uuid, timestamptz, text) from public;
revoke all on function public.record_engagement_retest(uuid, text, jsonb, uuid, timestamptz, text) from anon, authenticated;
grant execute on function public.record_engagement_retest(uuid, text, jsonb, uuid, timestamptz, text) to service_role;

-- The stop path (104), now also cancelling a retest that is waiting: the
-- permission to test again ends with the engagement. Otherwise as 104.
create or replace function public.abort_engagement(p_engagement_id uuid, p_reason text)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_state text;
  v_hosts text[];
  v_withdrawn integer;
begin
  select state into v_state from engagements where id = p_engagement_id for update;
  if not found then
    return jsonb_build_object('outcome', 'not_found');
  end if;
  if v_state = 'closed' then
    return jsonb_build_object('outcome', 'closed');
  end if;

  if v_state <> 'aborted' then
    update engagements set state = 'aborted', aborted_at = now(), abort_reason = p_reason where id = p_engagement_id;
  end if;

  with revoked as (
    update offensive_scan_authorizations set revoked_at = now()
    where engagement_id = p_engagement_id and revoked_at is null
    returning target_host
  )
  select coalesce(array_agg(target_host order by target_host), '{}') into v_hosts from revoked;

  with withdrawn as (
    update exploit_simulations set status = 'withdrawn', status_changed_at = now()
    where engagement_id = p_engagement_id and status in ('planned', 'accepted', 'validation_scheduled')
    returning 1
  )
  select count(*) into v_withdrawn from withdrawn;

  update engagement_retests set status = 'cancelled', answered_at = now()
    where engagement_id = p_engagement_id and status = 'requested';

  return jsonb_build_object(
    'outcome', case when v_state = 'aborted' then 'already_aborted' else 'aborted' end,
    'from', v_state,
    'revoked_hosts', to_jsonb(v_hosts),
    'simulations_withdrawn', v_withdrawn
  );
end;
$$;

revoke all on function public.abort_engagement(uuid, text) from public;
revoke all on function public.abort_engagement(uuid, text) from anon, authenticated;
grant execute on function public.abort_engagement(uuid, text) to service_role;
