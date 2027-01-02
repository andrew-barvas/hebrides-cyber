// Emails people the new entries on the public threat list that match a search
// they saved (src/lib/threatWatch/threatSearches.ts), or that they follow without
// an account (threatFollows.ts). Run by
// .github/workflows/emerging-threats.yml after the list is updated.
//
//   npm run threats:searches -- --dry-run    counts who would be emailed; sends and records nothing
//
// Exits 1 when a read, a write or a send failed. The next run tries again.
import { forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { runThreatFollows } from "../lib/threatWatch/threatFollows";
import { runThreatSearches } from "../lib/threatWatch/threatSearches";

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const supabase = createScriptSupabase();
  const s = await runThreatSearches(supabase, { dryRun });
  if (s.skipped) console.log(`Saved threat searches: skipped (${s.skipped}).`);
  else console.log(`Saved threat searches${dryRun ? " (dry run)" : ""}: ${s.searches} saved, ${s.due} with something new, ${s.emailsSent} email(s) sent, ${s.posted} posted to channels, ${s.notPosted} refused by a channel.`);
  const f = await runThreatFollows(supabase, { dryRun });
  if (f.skipped) console.log(`Followers: skipped (${f.skipped}).`);
  else console.log(`Followers${dryRun ? " (dry run)" : ""}: ${f.following} followed, ${f.due} with something new, ${f.emailsSent} email(s) sent, ${f.expired} unconfirmed request(s) deleted.`);
  if (f.waiting > 0) console.log(`::warning::${f.waiting} follower(s) wait for tomorrow: today's limit for these emails is reached.`);
  const errors = [...s.errors, ...f.errors];
  for (const e of errors) console.error(`  - ${forPublicLog(e)}`);
  if (errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("send-threat-search-emails failed:", forPublicLog((err as Error).message ?? String(err)));
  process.exit(1);
});
