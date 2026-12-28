-- Migration 150: only the server adds a scan.
--
-- 001 let a signed-in customer add rows to public.scans from the browser. The
-- site never does: every scan is added through the service role, which these
-- policies don't apply to. Reading and deleting their own scans is unchanged.
--
-- Idempotent: safe to re-run.
drop policy if exists "Users can insert their own scans" on public.scans;
