// The daily look at connected cloud accounts (SC-35): lists what each has open
// to the internet and keeps the asset register in step. An account or service
// that can't be read removes nothing.
// Run daily by .github/workflows/data-retention-cleanup.yml, which has the key
// that opens the stored details, and our own AWS identity for read-only roles.
import { createScriptSupabase } from "../lib/scriptSupabase";
import { lookAtEveryCloudAccount } from "../lib/cloudSystems/store";
import { filterConsole } from "../lib/publicLog";
import { captureWorkerFatal, flushWorkerSentry, initWorkerSentry } from "../lib/workerSentry";

const WORKER = "cloud-systems";

async function main() {
  filterConsole();
  initWorkerSentry(WORKER);
  const r = await lookAtEveryCloudAccount(createScriptSupabase());
  console.log(`Cloud accounts: ${r.accounts} looked at, ${r.found} system(s) found, ${r.partly} only partly read, ${r.refused} refused, ${r.failed} failed.`);
  // Every one failing is ours to fix (a key, the database), not a customer's.
  if (r.accounts > 0 && r.failed === r.accounts) throw new Error("every cloud account failed");
  await flushWorkerSentry();
}

main().catch(async (err) => {
  console.error("look-at-cloud-accounts failed:", err);
  captureWorkerFatal(err, WORKER, "main");
  await flushWorkerSentry();
  process.exit(1);
});
