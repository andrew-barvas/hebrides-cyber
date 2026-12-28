// The asset register's daily reconcile (docs/ASSET-REGISTER.md §7.2). Per
// owner it reads every source in full and writes only the differences, so a
// run with no change writes nothing. The first run is the phase 1 back-fill.
// A source whose read fails changes nothing (rule 7) and is retried next
// run; one that fails three runs in a row raises a single Sentry event.
// Run daily by .github/workflows/data-retention-cleanup.yml.
//
//   npx tsx src/scripts/reconcile-asset-register.ts [--owner <uuid>]
import { createScriptSupabase } from "../lib/scriptSupabase";
import { listRegisterOwners, reconcileOwner, recordSyncRuns } from "../lib/assetRegister/store";
import { captureWorkerFatal, flushWorkerSentry, initWorkerSentry } from "../lib/workerSentry";
import { forPublicLog } from "../lib/publicLog";

const WORKER = "asset-register-reconcile";

async function main() {
  initWorkerSentry(WORKER);
  const db = createScriptSupabase();
  const ownerArg = process.argv.indexOf("--owner");
  const owners = ownerArg >= 0 ? [process.argv[ownerArg + 1]] : await listRegisterOwners(db);

  let failed = 0;
  let written = 0;
  for (const owner of owners) {
    const now = new Date();
    const result = await reconcileOwner(db, owner, now);
    if (result.error && result.completeSources.length === 0 && result.failedSources.length === 0) {
      // The register itself couldn't be read: before the migration, or down.
      console.error(`  ${owner}: register unavailable (${forPublicLog(result.error)})`);
      failed++;
      continue;
    }
    const alert = await recordSyncRuns(db, owner, result, now);
    for (const source of alert) captureWorkerFatal(new Error(`asset register: ${source} failed 3 runs in a row`), WORKER, `asset_register.${source}`);
    if (result.applied) written += result.applied.inserted + result.applied.updated + result.applied.sources + result.applied.events;
    if (!result.ok) {
      failed++;
      console.error(`  ${owner}: ${result.error ? forPublicLog(result.error) : `couldn't read ${result.failedSources.join(", ")}`}`);
    }
  }
  console.log(`Asset register reconcile: ${owners.length} account(s), ${written} write(s), ${failed} with a failed source.`);
  await flushWorkerSentry();
}

main().catch(async (err) => {
  console.error("reconcile-asset-register failed:", err);
  captureWorkerFatal(err, WORKER, "main");
  await flushWorkerSentry();
  process.exit(1);
});
