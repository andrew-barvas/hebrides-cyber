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
// Then, when THREAT_WATCH_ENABLED=true, the Threat Watch catalogue
// (src/lib/threatWatch/job.ts): every KEV addition in the window not yet in the
// catalogue becomes a draft threat, the starter threats are added if missing,
// and the KEV, EPSS and exploit-code intel on catalogue CVEs is refreshed.
//
// The KEV window is measured from this script's last successful run
// (threat_watch_runs, migration 093): max(3 days, now − last success + 6
// hours), so a run GitHub skipped is covered by the next (THREAT-WATCH.md
// §10.3). --skip-if-recent (the workflow's backup cron line) stops when
// another run succeeded in the last 2 hours.
//
// E-79 (src/lib/kevRecheck/): a website or service match queues a same-day,
// version-and-banner-only recheck of the host instead of an alert on the old
// scan, and the run ends with the recheck sweep (settle finished rechecks,
// alert on overdue ones, retry undelivered alerts). KEV_RECHECK_ENABLED=false
// switches that off and alerts the E-68 way.
//
// --dry-run prints the matches and writes/sends nothing.
// Exit code 1 when the KEV feed can't be read, a write or send failed, or a
// lookup failed on a CVE's last day in the KEV window. A failed lookup is
// never treated as "not affected": earlier in the window it is a warning and
// the next run (6 hours later) checks the CVE again.
import { appendFileSync } from "node:fs";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { runEmergingThreatCheck } from "../lib/emergingThreatAlerts";
import { runKitWatchCheck } from "../lib/kitWatch/job";
import { objectCveIndexStore } from "../lib/cveIndexObjects";
import { cveIndexObjectStore } from "../lib/objectStore";
import { loadEpss, loadExploitDb, loadKev, loadKevForJob, loadPocIndex } from "../lib/scanners/threatIntel";
import { threatWatchEnabled } from "../lib/threatWatch/config";
import { runThreatCatalogue } from "../lib/threatWatch/job";
import { kevLookbackDays, readRun, recordRun, RUN_JOBS, succeededRecently } from "../lib/threatWatch/watermark";
import { sweepKevRechecks } from "../lib/kevRecheck/service";
import { forPublicLog } from "../lib/publicLog";

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const supabaseAdmin = createScriptSupabase();
  const startedAt = new Date();

  // The watermark. Unreadable (or before migration 093): the fixed 3-day window, as before.
  let lastSuccess: string | null = null;
  let watermarkReadable = false;
  try {
    const run = await readRun(supabaseAdmin, RUN_JOBS.emergingThreats);
    watermarkReadable = !run.migrationPending;
    lastSuccess = run.row?.last_success_at ?? null;
  } catch (err) {
    console.log(`::warning::${(err as Error).message}; using the default KEV window`);
  }
  if (process.argv.includes("--skip-if-recent") && succeededRecently(lastSuccess, startedAt)) {
    console.log(`Emerging threats: skipped, another run succeeded at ${lastSuccess}.`);
    return;
  }
  const lookbackDays = watermarkReadable ? kevLookbackDays(lastSuccess, startedAt) : undefined;

  // E-79 kill switch: KEV_RECHECK_ENABLED=false goes back to alerting on the
  // last scan straight away, without a same-day recheck.
  const recheckSites = process.env.KEV_RECHECK_ENABLED !== "false";
  // Every step below reads this list; here it is tried more than once, and kept.
  await loadKevForJob(startedAt.getTime());
  const summary = await runEmergingThreatCheck(supabaseAdmin, {
    dryRun,
    lookbackDays,
    recheckSites,
    nvdApiKey: process.env.NVD_API_KEY || undefined,
    log: (line) => console.log(line),
  });

  console.log(
    `Emerging threats${dryRun ? " (dry run)" : ""}: ${summary.kevAdditions} KEV addition(s), ` +
      `${summary.cvesEvaluated.length} evaluated, ${summary.cvesPending.length} awaiting NVD analysis, ` +
      `${summary.ownersChecked} owner(s), ${summary.hostsChecked} site(s), ${summary.matches.length} match(es), ` +
      `${summary.notified} notified, ${summary.rechecksQueued} host recheck(s) queued, ${summary.lookupsToRetry.length} lookup(s) to retry, ${summary.errors.length} error(s).`
  );
  for (const m of summary.matches) {
    console.log(
      `  ${m.match.tier.padEnd(17)} ${m.kev.cveId} ${m.match.product} ${m.match.detectedVersion ?? "(version unknown)"} [${m.match.reason}] owner=${m.ownerId}`
    );
  }
  if (summary.migrationPending) console.log("Migration 045 is not applied — nothing was recorded or sent.");
  // emerging-threats.yml starts scheduled-scans.yml's queue worker when this is non-zero (E-79).
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `rechecks_queued=${summary.rechecksQueued}\n`);
  for (const note of summary.lookupsToRetry) console.log(`::warning::${note} (checked again next run)`);
  for (const err of summary.errors) console.error(`  - ${forPublicLog(err)}`);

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
  for (const err of kit.errors) console.error(`  - ${forPublicLog(err)}`);

  let catalogueErrors = 0;
  if (threatWatchEnabled()) {
    const kevIndex = await loadKev(now.getTime());
    const cat = await runThreatCatalogue(
      supabaseAdmin,
      {
        candidates: summary.kevCandidates,
        intel: { kev: kevIndex, loadEpss, loadExploitDb: () => loadExploitDb(now.getTime()), loadPocIndex: () => loadPocIndex(now.getTime()) },
        now,
      },
      { dryRun, log: (line) => console.log(line) }
    );
    console.log(
      `Threat Watch catalogue${dryRun ? " (dry run)" : ""}: ${cat.drafted.length} KEV draft(s) [${cat.drafted.join(", ")}], ` +
        `${cat.rulesAdded.length} draft(s) given rules, ${cat.kevEnriched.length} advisory draft(s) now on KEV, ${cat.startersAdded.length} starter(s) added, ${cat.startersUpdated.length} starter(s) given new rules, ${cat.intelRefreshed} CVE(s) refreshed, ${cat.errors.length} error(s).`
    );
    if (cat.skipped) console.log(`  skipped: ${cat.skipped}`);
    if (cat.migrationPending) console.log("Migration 090 is not applied — the Threat Watch catalogue did nothing.");
    for (const w of cat.intelWarnings) console.log(`::warning::${w}`);
    for (const err of cat.errors) console.error(`  - ${forPublicLog(err)}`);
    catalogueErrors = cat.errors.length;
  } else {
    console.log("Threat Watch catalogue: off (THREAT_WATCH_ENABLED is not true).");
  }

  // E-79 sweep: settle rechecks the worker finished but didn't settle, alert on
  // the last scan for rechecks that failed or ran out of time, and retry
  // undelivered KEV alerts. Runs every time, KEV additions or not.
  let sweepErrors = 0;
  if (recheckSites && !dryRun) {
    const sweep = await sweepKevRechecks(supabaseAdmin, { now: new Date(), siteUrl: process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk" });
    console.log(
      `KEV rechecks: ${sweep.settled} settled, ${sweep.overdue} overdue or failed (alerted on the last scan), ${sweep.alertsSent} alert(s) sent, ${sweep.errors.length} error(s).`
    );
    if (sweep.migrationPending) console.log("Migration 098 is not applied — the KEV recheck sweep did nothing.");
    for (const err of sweep.errors) console.error(`  - ${forPublicLog(err)}`);
    sweepErrors = sweep.errors.length;
  }

  const failures = summary.errors.length + kit.errors.length + catalogueErrors + sweepErrors;
  if (failures > 0) {
    // The watermark stays put, so the next run's window still covers this one.
    if (!dryRun && watermarkReadable) await recordRun(supabaseAdmin, RUN_JOBS.emergingThreats, { error: `${failures} error(s)` });
    process.exit(1);
  }
  if (!dryRun && watermarkReadable) {
    const err = await recordRun(supabaseAdmin, RUN_JOBS.emergingThreats, { succeededAt: startedAt.toISOString(), error: null });
    if (err) console.log(`::warning::${err}`);
  }
}

main().catch((err) => {
  console.error("check-emerging-threats failed:", (err as Error).message);
  process.exit(1);
});
