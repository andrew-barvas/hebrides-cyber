// Moves every saved customer secret from the old encryption key to the new one.
// One step of docs/RUNBOOK.md 7.4: don't run it on its own. The logic is
// src/lib/secretReseal.ts.
//
// Counts only by default. Pass --confirm to write. Safe to stop and run again.
// Exits 1 unless a fresh count finds every secret on the main key (or, when only
// counting, if any can't be opened).
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... CREDENTIALS_ENC_KEY=<new> CREDENTIALS_ENC_KEY_SECOND=<old> npm run secrets:change-key [-- --confirm]
// or from GitHub: Actions -> "Encrypt stored secrets" -> change_key.
import { createScriptSupabase } from "../lib/scriptSupabase";
import { resealReport, resealSecrets, totals } from "../lib/secretReseal";

async function main() {
  const confirm = process.argv.includes("--confirm");
  const db = createScriptSupabase();
  if (confirm) {
    console.log("Moving saved secrets to the main key.");
    for (const line of resealReport(await resealSecrets(db, { dryRun: false })).lines) console.log(line);
    console.log("\nCounting again:");
  } else {
    console.log("COUNT ONLY: nothing will be changed. Pass --confirm to move them.");
  }
  const counts = await resealSecrets(db, { dryRun: true });
  const { finished, lines } = resealReport(counts);
  for (const line of lines) console.log(line);
  if (confirm ? !finished : totals(counts).unreadable > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exit(1);
});
