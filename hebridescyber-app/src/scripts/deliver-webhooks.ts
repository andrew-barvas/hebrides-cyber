// Sends due Threat Watch webhook deliveries (docs/THREAT-WATCH.md §7.3), from
// .github/workflows/webhook-deliveries.yml every 10 minutes. Retries follow
// the backoff in src/lib/webhookQueue.ts; a delivery is only ever claimed by
// one worker (claim_webhook_deliveries, SKIP LOCKED).
//
//   npm run webhooks:deliver
//
// Then sends new activity log entries to the monitoring systems customers have
// connected (src/lib/siemActivity.ts), and the events one of those systems
// didn't accept before (src/lib/siemWaiting.ts), even while webhooks are paused.
// Before all of that, pages an on-call service didn't accept (src/lib/oncallWaiting.ts),
// then alerts a Slack or Teams channel didn't (src/lib/chatWaiting.ts), then emails
// our provider didn't (src/lib/emailWaiting.ts).
//
// Exits 1 when the queue couldn't be read or a result couldn't be recorded;
// a receiver that fails is data on the delivery row, not a failed run.
import { createScriptSupabase } from "../lib/scriptSupabase";
import { runWebhookDeliveries } from "../lib/threatWatch/deliveries";
import { forPublicLog } from "../lib/publicLog";
import { sendActivity } from "../lib/siemActivity";
import { sendWaiting, tellAboutFailing } from "../lib/siemWaiting";
import { sendWaitingPages, tellAboutPaging } from "../lib/oncallWaiting";
import { sendWaitingChatAlerts } from "../lib/chatWaiting";
import { sendWaitingEmails } from "../lib/emailWaiting";

async function main() {
  const supabase = createScriptSupabase();
  // First: someone may need to get out of bed for these.
  const pages = await sendWaitingPages(supabase);
  console.log(`On-call pages: ${pages.sent} sent, ${pages.failing} connection(s) still not accepting them.`);
  const paged = await tellAboutPaging(supabase);
  console.log(`On-call connections failing: ${paged.told} owner(s) told.`);
  const chat = await sendWaitingChatAlerts(supabase);
  console.log(`Slack and Teams alerts: ${chat.sent} sent late, ${chat.failing} channel(s) still not accepting them.`);
  const mail = await sendWaitingEmails(supabase);
  console.log(`Emails: ${mail.sent} sent late, ${mail.waiting} still waiting, ${mail.dropped} dropped.`);
  const summary = await runWebhookDeliveries(supabase, { worker: `gha-${process.env.GITHUB_RUN_ID ?? "local"}` });
  if (summary.skipped) console.log(`Webhook deliveries: skipped (${summary.skipped}).`);
  else console.log(`Webhook deliveries: ${summary.claimed} claimed, ${summary.succeeded} delivered, ${summary.retrying} to retry, ${summary.dead} given up.`);
  const activity = await sendActivity(supabase);
  console.log(`Activity logs: ${activity.connections} connected, ${activity.sent} events sent, ${activity.failing} not accepting them.`);
  const waiting = await sendWaiting(supabase);
  console.log(`Waiting events: ${waiting.sent} sent, ${waiting.failing} connection(s) still not accepting them.`);
  const told = await tellAboutFailing(supabase);
  console.log(`Connections failing for an hour: ${told.told} owner(s) told.`);
  const errors = [...pages.errors, ...paged.errors, ...chat.errors, ...mail.errors, ...summary.errors, ...activity.errors, ...waiting.errors, ...told.errors];
  for (const e of errors) console.error(`  - ${forPublicLog(e)}`);
  if (errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("deliver-webhooks failed:", (err as Error).message);
  process.exit(1);
});
