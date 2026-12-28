-- Migration 167: a report for one of an agency's clients, sent on a schedule
-- (src/lib/clientReports.ts).
--
--   scheduled_reports.kind       gains client.
--   scheduled_reports.client_id  whose report it is. One schedule a client, and
--                                it goes when the client is deleted.
--
-- Existing rows and access rules are unchanged. The key on (client, owner)
-- stops a schedule naming another account's client, whoever writes the row.
--
-- Idempotent: safe to re-run.
alter table public.scheduled_reports add column if not exists client_id uuid;

alter table public.scheduled_reports drop constraint if exists scheduled_reports_kind;
alter table public.scheduled_reports add constraint scheduled_reports_kind check (kind in ('scan', 'threat_watch', 'threat_portfolio', 'board', 'client'));

alter table public.scheduled_reports drop constraint if exists scheduled_reports_client;
alter table public.scheduled_reports add constraint scheduled_reports_client check ((kind = 'client') = (client_id is not null));

alter table public.scheduled_reports drop constraint if exists scheduled_reports_client_fk;
alter table public.scheduled_reports add constraint scheduled_reports_client_fk foreign key (client_id, owner) references public.clients (id, owner) on delete cascade;

create unique index if not exists scheduled_reports_client_idx on public.scheduled_reports (client_id) where client_id is not null;
