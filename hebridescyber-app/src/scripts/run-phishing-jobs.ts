// Phishing awareness scheduled job (src/lib/phishing/job.ts), run by
// .github/workflows/phishing-jobs.yml. Exits straight away, sending nothing,
// unless PHISHING_ENABLED=true, PHISHING_SIMULATION_DOMAINS and
// PHISHING_TOKEN_SECRET are all set (OT-59, OT-60).
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/run-phishing-jobs.ts
import { logAuditEvent } from "../lib/audit";
import { readPhishingConfig } from "../lib/phishing/config";
import { runPhishingJobs } from "../lib/phishing/job";
import { forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";

async function main() {
  const config = readPhishingConfig();
  if (!config.enabled) {
    console.log("[phishing] PHISHING_ENABLED is off; nothing to do.");
    return;
  }
  const sb = createScriptSupabase();
  const report = await runPhishingJobs(sb, config, {
    audit: (action, resourceType, resourceId, metadata) => logAuditEvent(sb, { actorId: null, ownerId: null, action, resourceType, resourceId, metadata }),
  });
  console.log("[phishing]", JSON.stringify({ ...report, errors: report.errors.map(forPublicLog) }));
  if (report.errors.length) process.exit(1);
}

main().catch((err) => {
  console.error("[phishing] failed:", (err as Error).message);
  process.exit(1);
});
