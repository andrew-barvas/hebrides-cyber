// Daily Threat Watch staleness check (docs/THREAT-WATCH.md §10.3), run by
// .github/workflows/db-size-guard.yml when THREAT_WATCH_ENABLED is on. The
// engine's own run can't report that it didn't run, so this separate daily
// job emails the admin when the last success (threat_watch_runs) of the engine,
// the exploited-flaws list or the vendor advisories is older than 12 hours, and
// exits 1 so the failed run alerts the owner too. The admin Threats tab shows
// the same lines. An error's text goes in the email, never in this public log.
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/threat-watch-staleness.ts
import { appendFile } from "node:fs/promises";
import { sendEmail } from "../lib/email";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { threatWatchEnabled } from "../lib/threatWatch/config";
import { lateEmail, loadRunHealth } from "../lib/threatWatch/sourceFreshness";

async function main() {
  if (!threatWatchEnabled()) {
    console.log("Threat Watch staleness: off (THREAT_WATCH_ENABLED is not true).");
    return;
  }
  const supabase = createScriptSupabase();
  const health = await loadRunHealth(supabase);
  if (!health) {
    console.log("Threat Watch staleness: migration 093 is not applied yet.");
    return;
  }
  const lines = health.map((h) => h.message);
  console.log(lines.join("\n"));
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, `### Threat Watch\n\n${lines.map((l) => `- ${l}`).join("\n")}\n`);
  const email = lateEmail(health);
  if (!email) return;

  const sent = await sendEmail({ to: process.env.ALERT_EMAIL || "admin@hebridescyber.co.uk", ...email });
  if (!sent.ok) console.error(`Staleness email not sent: ${sent.error}`);
  process.exit(1);
}

main().catch((err) => {
  console.error("threat-watch-staleness failed:", (err as Error).message);
  process.exit(1);
});
