-- Migration 132: DNS alerts for DKIM, DNSSEC, CAA and addresses.
--
-- dns_snapshots (049) gains what else src/lib/attackSurfaceMonitor.ts compares
-- after each scan:
--   dkim       each usual selector with a key, and a short fingerprint of it
--   dnssec     'signed', or NULL when the domain isn't
--   caa        the CAA records
--   addresses  the A and AAAA addresses seen so far, newest first, up to 40
--
-- known_fields still says which columns mean anything, so on existing rows the
-- first answer for each new one is stored as its starting point, not reported.
--
-- Idempotent: safe to re-run.

alter table public.dns_snapshots add column if not exists dkim text[];
alter table public.dns_snapshots add column if not exists dnssec text;
alter table public.dns_snapshots add column if not exists caa text[];
alter table public.dns_snapshots add column if not exists addresses text[];
