-- 095_threat_advisory_origin.sql
--
-- Threat Watch early intake (docs/THREAT-WATCH.md §20, E-83): threats drafted
-- automatically from vendor advisories (Microsoft's Security Update Guide,
-- Oracle's security advisories, NCSC alerts) before CISA's KEV lists them get
-- origin 'advisory_auto'. Widens 090's CHECK on threats.origin; nothing else
-- changes. Drafts stay service-role only (090's RLS), and only a curator
-- publishes.
--
-- Idempotent: the constraint is dropped by name and re-added.

alter table public.threats drop constraint if exists threats_origin_check;
alter table public.threats
  add constraint threats_origin_check check (origin in ('kev_auto', 'advisory_auto', 'curated'));
