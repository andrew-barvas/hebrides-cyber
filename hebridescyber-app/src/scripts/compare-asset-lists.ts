// The nightly comparison of the asset register with the older lists it will
// replace (docs/ASSET-REGISTER.md 6.6). Runs right after the register's
// reconcile, in .github/workflows/data-retention-cleanup.yml. It writes only
// asset_list_checks. The log is public, so it gives counts and account ids;
// which assets differed is in the table.
//
//   npx tsx src/scripts/compare-asset-lists.ts
import { checkOwner, forgetOldChecks, loadCleanDays } from "../lib/assetRegister/compareStore";
import { REGISTER_READERS } from "../lib/assetRegister/readSwitch";
import { listRegisterOwners } from "../lib/assetRegister/store";
import { loadEligibleOwners } from "../lib/emergingThreatAlerts";
import { forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { threatWatchEnabled } from "../lib/threatWatch/config";
import { captureWorkerFatal, flushWorkerSentry, initWorkerSentry } from "../lib/workerSentry";

const WORKER = "asset-list-comparison";

async function main() {
  initWorkerSentry(WORKER);
  const db = createScriptSupabase();
  const now = new Date();
  const watching = threatWatchEnabled();
  const eligible = new Map(watching ? (await loadEligibleOwners(db)).map((o) => [o.ownerId, o]) : []);

  let failed = 0;
  let differences = 0;
  const owners = await listRegisterOwners(db);
  for (const owner of owners) {
    for (const check of await checkOwner(db, owner, watching ? eligible.get(owner) ?? null : "off", now)) {
      if (!check.ok) {
        failed++;
        console.error(`  ${owner}: ${check.list} couldn't be compared (${forPublicLog(check.error ?? "unknown error")})`);
      } else if (check.unexplained > 0) {
        differences += check.unexplained;
        console.error(`  ${owner}: ${check.list} has ${check.unexplained} unexplained difference(s)`);
      }
    }
  }
  const pruned = await forgetOldChecks(db, now);
  if (pruned) console.error(`  old checks weren't removed (${forPublicLog(pruned)})`);
  for (const list of REGISTER_READERS) {
    if (list === "threat_watch" && !watching) console.log("threat_watch: not compared (THREAT_WATCH_ENABLED is not true).");
    else console.log(`${list}: ${await loadCleanDays(db, list)} clean day(s) of the 30 needed.`);
  }
  console.log(`Asset list comparison: ${owners.length} account(s), ${differences} unexplained difference(s), ${failed} failed check(s).`);
  if (differences + failed > 0) captureWorkerFatal(new Error("The asset lists differ, or couldn't be compared: see asset_list_checks"), WORKER, "asset_lists");
  await flushWorkerSentry();
}

main().catch(async (err) => {
  console.error("compare-asset-lists failed:", forPublicLog((err as Error).message));
  captureWorkerFatal(err, WORKER, "main");
  await flushWorkerSentry();
  process.exit(1);
});
