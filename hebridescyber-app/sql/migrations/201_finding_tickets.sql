-- Migration 201: a test finding's ticket can follow it, from confirmed to retested
-- (src/lib/engagementTickets.ts, docs/WORK-LIST.md).
--
--   engagements.auto_tickets
--       the customer's own choice, off until they make it: each confirmed finding
--       gets one ticket in their tracker, and we keep an eye on it from then on.
--   engagement_finding_work.ticket_claimed_at
--       someone is making the ticket, so nobody else does. It stays when we never
--       heard whether the tracker made one, because trying again could make two.
--   .ticket_failed_at    the tracker last said no, or couldn't be reached.
--   .ticket_checked_at   when we last knew the ticket was open.
--   .ticket_closed_at    when we saw that it was closed. That is somebody's word,
--                        never a fix: only a retest says that.
--   .ticket_result       the last retest result added to the ticket.
--
-- Service-role only, in both directions. engagements is read column by column
-- (176), so auto_tickets stays hidden because it isn't granted here.
--
-- Idempotent: safe to re-run.

alter table public.engagements add column if not exists auto_tickets boolean not null default false;

alter table public.engagement_finding_work add column if not exists ticket_claimed_at timestamptz;
alter table public.engagement_finding_work add column if not exists ticket_failed_at timestamptz;
alter table public.engagement_finding_work add column if not exists ticket_checked_at timestamptz;
alter table public.engagement_finding_work add column if not exists ticket_closed_at timestamptz;
alter table public.engagement_finding_work add column if not exists ticket_result text;

create index if not exists engagements_auto_tickets_idx on public.engagements (id) where auto_tickets;
