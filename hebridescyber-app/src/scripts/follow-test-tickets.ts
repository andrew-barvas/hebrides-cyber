// Tickets that follow a penetration-test finding (src/lib/engagementTickets.ts):
// makes the ones still waiting, notices the ones somebody closed, and adds retest
// results. Only for tests whose customer turned it on.
//
// Run each hour by .github/workflows/device-inventory-match.yml. Its log is public:
// it prints counts, never a customer, a finding or a tracker's words.
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... CREDENTIALS_ENC_KEY=... npx tsx src/scripts/follow-test-tickets.ts
import { followTestTickets } from "../lib/engagementTickets";
import { forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";

async function main() {
  const r = await followTestTickets(createScriptSupabase());
  console.log(`Test tickets: ${r.tests} test(s), ${r.made} made, ${r.waiting} waiting, ${r.unsure} may have been made, ${r.closed} newly closed, ${r.results} retest result(s) added.`);
  for (const e of r.errors) console.error(`  - ${forPublicLog(e)}`);
  if (r.errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("follow-test-tickets failed:", forPublicLog((err as Error).message));
  process.exit(1);
});
