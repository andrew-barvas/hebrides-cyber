-- Migration 202: reminders about a test (src/lib/engagementReminders.ts), kept with
-- the alerts already sent about it, so each goes once.
--
--   authorise_systems   the customer can sign now, and hasn't for every system
--   starting_soon       testing starts within three days
--   testing_ending      the testing window is about to close
--   retest_planned      a retest is planned for the next two days
--   retest_ending       permission for a retest is about to end, with no result yet
--   retest_available    a retest can be asked for: all is marked fixed, or time is short
--
-- Idempotent: safe to re-run.

alter table public.engagement_alerts drop constraint if exists engagement_alerts_event_check;
alter table public.engagement_alerts add constraint engagement_alerts_event_check
  check (event in (
    'testing_started', 'stopped', 'critical_finding', 'report_published', 'paused', 'restarted',
    'authorise_systems', 'starting_soon', 'testing_ending', 'retest_planned', 'retest_ending', 'retest_available'
  ));
