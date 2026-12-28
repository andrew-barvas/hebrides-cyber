// Threat Watch early intake (docs/THREAT-WATCH.md §20): drafts threats from
// Microsoft's Security Update Guide, Oracle's security advisories, NCSC alerts
// and the other makers' records in NVD, before CISA's KEV lists them. Drafts only: a curator publishes.
// Run by .github/workflows/emerging-threats.yml as its own step, after the KEV
// check; the logic is src/lib/threatWatch/advisoryJob.ts.
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... THREAT_WATCH_ENABLED=true npx tsx src/scripts/check-vendor-advisories.ts --dry-run
//
// --dry-run reads the feeds and the catalogue and prints what would be
// drafted, writing nothing.
// Exit code 1 when a feed couldn't be read or a write failed: a feed that
// can't be read is never "nothing new".
import { createScriptSupabase } from "../lib/scriptSupabase";
import { FEED_LABELS, ADVISORY_FEEDS, logSafe } from "../lib/threatWatch/advisoryFeeds";
import { runAdvisoryIntake } from "../lib/threatWatch/advisoryJob";
import { threatWatchEnabled } from "../lib/threatWatch/config";
import { recordRun, RUN_JOBS } from "../lib/threatWatch/watermark";

async function main() {
  if (!threatWatchEnabled()) {
    console.log("Vendor advisories: off (THREAT_WATCH_ENABLED is not true).");
    return;
  }
  const dryRun = process.argv.includes("--dry-run");
  const supabaseAdmin = createScriptSupabase();
  const startedAt = new Date().toISOString();
  const s = await runAdvisoryIntake(supabaseAdmin, { nvdApiKey: process.env.NVD_API_KEY || undefined }, { dryRun, log: (line) => console.log(line) });

  const perFeed = ADVISORY_FEEDS.map((f) => `${FEED_LABELS[f]} ${s.candidates[f]}`).join(", ");
  console.log(
    `Vendor advisories${dryRun ? " (dry run)" : ""}: qualifying ${perFeed}; ${s.drafted.length} new draft(s) [${s.drafted.map((k) => logSafe(k, 90)).join(", ")}], ` +
      `${s.enriched.length} existing draft(s) given a source, ${s.known} already in the catalogue, ${s.listOnly} on the automatic list only, details stored for ${s.factsStored}, ${s.errors.length} error(s).`
  );
  for (const e of s.enriched) console.log(`  + ${logSafe(e)}`);
  for (const f of ADVISORY_FEEDS) {
    if (s.deferred[f] > 0) console.log(`::warning::${FEED_LABELS[f]}: ${s.deferred[f]} more qualifying advisory CVE(s) wait for the next run (cap per run).`);
  }
  if (s.skipped) console.log(`  skipped: ${s.skipped}`);
  if (s.migrationPending) console.log("Migration 096 is not applied — vendor-advisory drafts did nothing.");
  if (s.factsPending) console.log("Migration 102 is not applied — the advisory details were not stored.");
  for (const n of s.notices) console.log(`::notice::${logSafe(n, 240)}`);
  for (const err of s.errors) console.error(`  - ${logSafe(err, 240)}`);
  // /threats says so when this check fails, because its automatic list shows these advisories.
  if (!dryRun && !s.skipped) {
    const recordError = await recordRun(supabaseAdmin, RUN_JOBS.vendorAdvisories, { startedAt, ...(s.errors.length > 0 ? { error: s.errors.join("; ") } : { succeededAt: new Date().toISOString(), error: null }) });
    if (recordError) {
      console.error(`  - ${logSafe(recordError, 240)}`);
      process.exit(1);
    }
  }
  if (s.errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("check-vendor-advisories failed:", logSafe((err as Error).message ?? String(err), 240));
  process.exit(1);
});
