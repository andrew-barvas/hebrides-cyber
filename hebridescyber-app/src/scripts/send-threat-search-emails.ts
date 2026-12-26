// Emails people the new entries on the public threat list that match a search
// they saved (src/lib/threatWatch/threatSearches.ts). Run by
// .github/workflows/emerging-threats.yml after the list is updated.
//
//   npm run threats:searches -- --dry-run    counts who would be emailed; sends and records nothing
//
// Exits 1 when a read, a write or a send failed. The next run tries again.
import { forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { runThreatSearches } from "../lib/threatWatch/threatSearches";

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const s = await runThreatSearches(createScriptSupabase(), { dryRun });
  if (s.skipped) console.log(`Saved threat searches: skipped (${s.skipped}).`);
  else console.log(`Saved threat searches${dryRun ? " (dry run)" : ""}: ${s.searches} saved, ${s.due} with something new, ${s.emailsSent} email(s) sent.`);
  for (const e of s.errors) console.error(`  - ${forPublicLog(e)}`);
  if (s.errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("send-threat-search-emails failed:", forPublicLog((err as Error).message ?? String(err)));
  process.exit(1);
});
