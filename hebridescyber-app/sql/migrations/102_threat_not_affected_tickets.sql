-- Migration 102: Threat Watch "not affected" statements and tickets from
-- exposures (E-80 phase 7b, docs/THREAT-WATCH.md §3.8, §4.3, §4.5).
--
--   threat_exposures.status        gains not_affected: reached only through an
--                                  approved statement, reopened by the engine
--                                  when new evidence shows the asset Exposed.
--                                  It is never a fix and never counts as one.
--   threat_exposures.vex_justification, vex_detail
--                                  the approved statement: one of the five
--                                  justifications CISA's VEX guidance lists
--                                  (OpenVEX's names) and a note. The CycloneDX
--                                  export maps each to its nearest CycloneDX
--                                  1.5 value (src/lib/threatWatch/vex.ts).
--   threat_risk_acceptances.vex_justification, vex_detail
--                                  the same two on the request, so the approver
--                                  sees what they are approving.
--   ticket_links.exposure_id       the exposure a Threat Watch ticket was made
--                                  for (check_id is threat_watch.<slug> and
--                                  target_host the asset key, as §4.5 says).
--   ticket_links.resolved_seen_at  when the poll first saw the ticket resolved
--                                  in the tracker and asked for a recheck, so
--                                  one resolution asks once.
--
-- Scheduled Threat Watch reports need nothing new: migration 101 added
-- scheduled_reports.kind, threat_view_id and sections.
--
-- No new table and no new foreign key to auth.users. RLS is unchanged: these
-- tables are read by the account and its team and written by the service role.
--
-- Idempotent — safe to re-run.

-- ---------------------------------------------------------------------------
-- The not_affected status
alter table public.threat_exposures drop constraint if exists threat_exposures_status_check;
alter table public.threat_exposures add constraint threat_exposures_status_check
  check (status in ('open', 'in_progress', 'patched_unverified', 'verified_fixed', 'no_longer_seen', 'risk_requested', 'risk_accepted', 'not_affected'));

alter table public.threat_exposures add column if not exists vex_justification text;
alter table public.threat_exposures add column if not exists vex_detail text;
alter table public.threat_exposures drop constraint if exists threat_exposures_vex;
alter table public.threat_exposures add constraint threat_exposures_vex check (
  (vex_justification is null or vex_justification in ('component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path', 'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist'))
  and (vex_detail is null or length(vex_detail) <= 1000)
);

alter table public.threat_risk_acceptances add column if not exists vex_justification text;
alter table public.threat_risk_acceptances add column if not exists vex_detail text;
alter table public.threat_risk_acceptances drop constraint if exists threat_risk_vex;
alter table public.threat_risk_acceptances add constraint threat_risk_vex check (
  (kind = 'accept_risk' and vex_justification is null and vex_detail is null)
  or (kind = 'not_affected' and vex_justification in ('component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path', 'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist') and length(vex_detail) between 1 and 1000)
);

create index if not exists threat_exposures_not_affected_idx on public.threat_exposures (owner, threat_id) where status = 'not_affected';

-- ---------------------------------------------------------------------------
-- Tickets from exposures
alter table public.ticket_links add column if not exists exposure_id uuid references public.threat_exposures (id) on delete cascade;
alter table public.ticket_links add column if not exists resolved_seen_at timestamptz;

create index if not exists ticket_links_exposure_idx on public.ticket_links (exposure_id) where exposure_id is not null;
create index if not exists ticket_links_open_threat_idx on public.ticket_links (owner) where exposure_id is not null and closed_at is null;
