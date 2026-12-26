// Keeps today's Pulse counts for every account that monitors a site
// (src/lib/pulseHistory.ts). Run by .github/workflows/due-reminders.yml. Its
// log is public: counts only.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npm run pulse:record
import { filterConsole, forPublicLog } from "../lib/publicLog";
import { recordPulseDays } from "../lib/pulseHistory";
import { createScriptSupabase } from "../lib/scriptSupabase";

filterConsole();

async function main() {
  const r = await recordPulseDays(createScriptSupabase());
  console.log(`Pulse: ${r.recorded} of ${r.accounts} accounts recorded, ${r.partial} with a part that couldn't be read.`);
  for (const e of r.errors) console.error(forPublicLog(e));
  if (r.errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("record-pulse-days failed:", forPublicLog((err as Error).message));
  process.exit(1);
});
