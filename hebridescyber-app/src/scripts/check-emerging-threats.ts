// Emerging-threat alerts: matches CVEs CISA newly added to its Known
// Exploited Vulnerabilities catalog against each paying customer's latest
// scans, records matches in emerging_threat_alerts and alerts the owner.
// Run every 6 hours by .github/workflows/emerging-threats.yml; the logic is
// src/lib/emergingThreatAlerts.ts (+ the pure matching in emergingThreats.ts).
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/check-emerging-threats.ts --dry-run
//
// Then Kit Watch (src/lib/kitWatch/job.ts): every Pro customer's declared
// office kit is re-checked against the whole KEV list (through the CPE → CVE
// index) and endoflife.date, and anything new is alerted.
//
// --dry-run prints the matches and writes/sends nothing.
// Exit code 1 when the KEV feed can't be read, a write or send failed, or a
// lookup failed on a CVE's last day in the KEV window. A failed lookup is
// never treated as "not affected": earlier in the window it is a warning and
// the next run (6 hours later) checks the CVE again.
import { createScriptSupabase } from "../lib/scriptSupabase";
import { runEmergingThreatCheck } from "../lib/emergingThreatAlerts";
import { runKitWatchCheck } from "../lib/kitWatch/job";
import { objectCveIndexStore } from "../lib/cveIndexObjects";
import { cveIndexObjectStore } from "../lib/objectStore";
import { loadKev } from "../lib/scanners/threatIntel";

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const supabaseAdmin = createScriptSupabase();

  const summary = await runEmergingThreatCheck(supabaseAdmin, {
    dryRun,
    nvdApiKey: process.env.NVD_API_KEY || undefined,
    log: (line) => console.log(line),
  });

  console.log(
    `Emerging threats${dryRun ? " (dry run)" : ""}: ${summary.kevAdditions} KEV addition(s), ` +
      `${summary.cvesEvaluated.length} evaluated, ${summary.cvesPending.length} awaiting NVD analysis, ` +
      `${summary.ownersChecked} owner(s), ${summary.hostsChecked} site(s), ${summary.matches.length} match(es), ` +
      `${summary.notified} notified, ${summary.lookupsToRetry.length} lookup(s) to retry, ${summary.errors.length} error(s).`
  );
  for (const m of summary.matches) {
    console.log(
      `  ${m.match.tier.padEnd(17)} ${m.kev.cveId} ${m.host} ${m.match.product} ${m.match.detectedVersion ?? "(version unknown)"} [${m.match.reason}] owner=${m.ownerId}`
    );
  }
  if (summary.migrationPending) console.log("Migration 045 is not applied — nothing was recorded or sent.");
  for (const note of summary.lookupsToRetry) console.log(`::warning::${note} (checked again next run)`);
  for (const err of summary.errors) console.error(`  - ${err}`);

  const now = new Date();
  const kit = await runKitWatchCheck(
    supabaseAdmin,
    { kev: await loadKev(now.getTime()), openIndexStore: async () => objectCveIndexStore(await cveIndexObjectStore(supabaseAdmin)), now },
    { dryRun, log: (line) => console.log(line) }
  );
  const statuses = Object.entries(kit.byStatus).map(([k, v]) => `${v} ${k}`).join(", ") || "none";
  console.log(
    `Kit Watch${dryRun ? " (dry run)" : ""}: ${kit.ownersChecked} owner(s), ${kit.itemsChecked} item(s) (${statuses}), ` +
      `${kit.kevMatches} KEV match(es), ${kit.notified} alert(s) sent, ${kit.eolNotified} end-of-life notice(s) sent, ${kit.errors.length} error(s).`
  );
  if (kit.migrationPending) console.log("Migration 088 is not applied — Kit Watch did nothing.");
  for (const err of kit.errors) console.error(`  - ${err}`);

  if (summary.errors.length > 0 || kit.errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("check-emerging-threats failed:", (err as Error).message);
  process.exit(1);
});
