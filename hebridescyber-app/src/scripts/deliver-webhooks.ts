// Sends due Threat Watch webhook deliveries (docs/THREAT-WATCH.md §7.3), from
// .github/workflows/webhook-deliveries.yml every 10 minutes. Retries follow
// the backoff in src/lib/webhookQueue.ts; a delivery is only ever claimed by
// one worker (claim_webhook_deliveries, SKIP LOCKED).
//
//   npm run webhooks:deliver
//
// Then sends new activity log entries to the monitoring systems customers have
// connected (src/lib/siemActivity.ts), even while webhooks are paused.
//
// Exits 1 when the queue couldn't be read or a result couldn't be recorded;
// a receiver that fails is data on the delivery row, not a failed run.
import { createScriptSupabase } from "../lib/scriptSupabase";
import { runWebhookDeliveries } from "../lib/threatWatch/deliveries";
import { forPublicLog } from "../lib/publicLog";
import { sendActivity } from "../lib/siemActivity";

async function main() {
  const supabase = createScriptSupabase();
  const summary = await runWebhookDeliveries(supabase, { worker: `gha-${process.env.GITHUB_RUN_ID ?? "local"}` });
  if (summary.skipped) console.log(`Webhook deliveries: skipped (${summary.skipped}).`);
  else console.log(`Webhook deliveries: ${summary.claimed} claimed, ${summary.succeeded} delivered, ${summary.retrying} to retry, ${summary.dead} given up.`);
  const activity = await sendActivity(supabase);
  console.log(`Activity logs: ${activity.connections} connected, ${activity.sent} events sent, ${activity.failing} not accepting them.`);
  const errors = [...summary.errors, ...activity.errors];
  for (const e of errors) console.error(`  - ${forPublicLog(e)}`);
  if (errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("deliver-webhooks failed:", (err as Error).message);
  process.exit(1);
});
