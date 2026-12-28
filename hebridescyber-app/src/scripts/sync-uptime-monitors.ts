// Refreshes every connected UptimeRobot account's monitor statuses and sends
// one down / recovered message per outage. Run by
// .github/workflows/uptime-sync.yml every 15 minutes.
//
// Without this the dashboard would only learn about an outage when the
// customer next opened it. Each owner costs one UptimeRobot list request
// (their own account's quota), and a provider failure for one owner never
// stops the others or changes any stored status. Owners whose subscription no
// longer includes uptime monitoring are skipped (uptimeService.ts's
// syncAllOwners holds the loop).
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... CREDENTIALS_ENC_KEY=... npx tsx src/scripts/sync-uptime-monitors.ts
import { createScriptSupabase } from "../lib/scriptSupabase";
import { planGate } from "../lib/planAccess";
import { sendUptimeAlert } from "../lib/uptimeAlerts";
import { syncAllOwners } from "../lib/uptimeService";
import { forPublicLog } from "../lib/publicLog";

async function main() {
  const db = createScriptSupabase();

  const result = await syncAllOwners(db, {
    gate: (client, owner) => planGate(client, owner, "pro"),
    sendAlert: sendUptimeAlert,
    log: (message) => console.warn(`[uptime] ${forPublicLog(message)}`),
  });
  if (!result.ok) {
    console.error("Failed to list uptime integrations:", result.error);
    process.exit(1);
  }
  const { synced, failed, lapsed, alerts, faults, unsent } = result.summary;
  console.log(`[uptime] synced ${synced}, failed ${failed}, skipped ${lapsed} (plan lapsed), alerts sent ${alerts}, not sent ${unsent}.`);
  if (unsent > 0) console.error(`::warning::${unsent} uptime message(s) reached no channel.`);
  if (faults > 0) process.exit(1);
}

main().catch((err) => {
  console.error("sync-uptime-monitors failed:", err);
  process.exit(1);
});
