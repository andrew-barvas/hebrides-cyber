// Daily Threat Watch staleness check (docs/THREAT-WATCH.md §10.3), run by
// .github/workflows/db-size-guard.yml when THREAT_WATCH_ENABLED is on. The
// engine's own run can't report that it didn't run, so this separate daily
// job emails the admin when the engine's last success (threat_watch_runs) is
// older than 12 hours, and exits 1 so the failed run alerts the owner too.
// The admin Threats tab shows the same line.
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/threat-watch-staleness.ts
import { appendFile } from "node:fs/promises";
import { sendEmail } from "../lib/email";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { threatWatchEnabled } from "../lib/threatWatch/config";
import { readRun, RUN_JOBS, staleness } from "../lib/threatWatch/watermark";

async function main() {
  if (!threatWatchEnabled()) {
    console.log("Threat Watch staleness: off (THREAT_WATCH_ENABLED is not true).");
    return;
  }
  const supabase = createScriptSupabase();
  const run = await readRun(supabase, RUN_JOBS.engine);
  if (run.migrationPending) {
    console.log("Threat Watch staleness: migration 093 is not applied yet.");
    return;
  }
  const s = staleness(run.row?.last_success_at ?? null, new Date());
  console.log(s.message);
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `### Threat Watch engine\n\n${s.message}\n`);
  if (!s.stale) return;

  const lastError = run.row?.last_error ? `<p>Last error: ${run.row.last_error.replace(/</g, "&lt;")}</p>` : "";
  const sent = await sendEmail({
    to: process.env.ALERT_EMAIL ?? "hello@hebridescyber.co.uk",
    subject: "Threat Watch engine hasn't run for over 12 hours",
    html: `<p>${s.message}</p>${lastError}<p>Customers' "Am I affected?" answers are going stale. Check the "Emerging Threat Alerts" and "Device inventory match" workflow runs in GitHub Actions.</p>`,
  });
  if (!sent.ok) console.error(`Staleness email not sent: ${sent.error}`);
  process.exit(1);
}

main().catch((err) => {
  console.error("threat-watch-staleness failed:", (err as Error).message);
  process.exit(1);
});
