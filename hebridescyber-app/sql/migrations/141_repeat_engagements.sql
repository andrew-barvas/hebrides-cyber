-- Migration 141: which engagement this one repeats
-- (src/lib/engagementComparison.ts).
--
-- A link and nothing more. A repeat starts as an ordinary `booked` engagement:
-- no contract, authorisation, window or signature comes with it.
--
-- Idempotent: safe to re-run.

alter table public.engagements add column if not exists previous_engagement_id uuid references public.engagements (id) on delete set null;

create index if not exists engagements_previous_idx on public.engagements (previous_engagement_id) where previous_engagement_id is not null;
