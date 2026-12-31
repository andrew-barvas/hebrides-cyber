// Threat Watch exposure engine run (docs/THREAT-WATCH.md §10.1, E-80 phase 2):
// queues every account whose scans, agents or kit changed since the last
// successful run (plus newly published threat versions, and once a day every
// account), then drains the queue, evaluating each account against every
// published threat. Logic: src/lib/threatWatch/runner.ts.
//
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... THREAT_WATCH_ENABLED=true npx tsx src/scripts/run-threat-watch.ts --dry-run
//
// Run by .github/workflows/emerging-threats.yml after the KEV check (every 6
// hours, with a backup cron line an hour later that passes --skip-if-recent),
// and hourly by device-inventory-match.yml so a finished scan or a new agent
// report is evaluated within the hour.
//
// --dry-run       evaluate every account and print the counts; write nothing
// --skip-if-recent  stop if another run succeeded in the last 2 hours and nothing is queued
//
// Exit code 1 when a job or a write failed (the watermark then stays put, so
// the next run covers the same window). A source that failed for an account
// is a warning: its assets show Couldn't check, never Not seen.
import { createScriptSupabase } from "../lib/scriptSupabase";
import { runThreatAlerts } from "../lib/threatWatch/alerts";
import { runChangeAlerts } from "../lib/threatWatch/changeAlerts";
import { runDeadlineReminders } from "../lib/threatWatch/deadlines";
import { recheckSoftwareLists } from "../lib/softwareLists";
import { runWebhookDeliveries } from "../lib/threatWatch/deliveries";
import { runThreatWatch } from "../lib/threatWatch/runner";
import { runFixTrackerSweep } from "../lib/threatWatch/sweep";
import { pollResolvedThreatTickets } from "../lib/threatWatch/threatTickets";
import { forPublicLog } from "../lib/publicLog";

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const skipIfRecent = process.argv.includes("--skip-if-recent");
  const supabase = createScriptSupabase();
  const summary = await runThreatWatch(supabase, { dryRun, skipIfRecent, log: (line) => console.log(line) });

  if (summary.skipped) {
    console.log(`Threat Watch engine: skipped (${summary.skipped}).`);
    return;
  }
  const totals = summary.owners.reduce(
    (t, o) => ({ assets: t.assets + o.assets, inserted: t.inserted + o.inserted, updated: t.updated + o.updated, events: t.events + o.events }),
    { assets: 0, inserted: 0, updated: 0, events: 0 }
  );
  console.log(
    `Threat Watch engine${dryRun ? " (dry run)" : ""}: ${summary.threats} threat(s), ${summary.queued} job(s) queued, ${summary.jobsDone} done, ${summary.jobsFailed} failed, ` +
      `${summary.owners.length} account(s) evaluated, ${totals.assets} asset(s), ${totals.inserted} new and ${totals.updated} changed exposure(s), ${totals.events} event(s).`
  );
  if (dryRun) {
    for (const o of summary.owners) {
      const affected = Object.entries(o.counts).filter(([, c]) => c.exposed + c.possibly > 0);
      for (const [threatId, c] of affected) console.log(`  ${o.ownerId} ${threatId}: ${c.exposed} exposed, ${c.possibly} possibly, ${c.error} couldn't check`);
    }
  }
  for (const w of summary.warnings) console.log(`::warning::${forPublicLog(w)}`);
  for (const e of summary.errors) console.error(`  - ${forPublicLog(e)}`);

  // The fix tracker (phase 5): settle rechecks, reopen expired accepted risks
  // and stamp missed deadlines, before the alerts read the events.
  let sweepErrors = 0;
  if (!dryRun) {
    const sweep = await runFixTrackerSweep(supabase);
    console.log(`Fix tracker: ${sweep.rechecksSettled} recheck(s) settled, ${sweep.risksExpired} accepted risk(s) expired, ${sweep.breachesStamped} deadline(s) missed.`);
    for (const e of sweep.errors) console.error(`  - fix tracker: ${forPublicLog(e)}`);
    sweepErrors = sweep.errors.length;
    // Tickets (phase 7b): a Threat Watch ticket resolved in the customer's
    // tracker asks for "check it's fixed". Only that check can confirm a fix.
    const tickets = await pollResolvedThreatTickets(supabase);
    if (tickets.asked + tickets.closed > 0) console.log(`Tickets: ${tickets.asked} asked about, ${tickets.resolved} newly resolved, ${tickets.rechecks} recheck(s) queued, ${tickets.deferred} left for the next run, ${tickets.closed} closed after a confirmed fix.`);
    for (const e of tickets.errors) console.error(`  - tickets: ${forPublicLog(e)}`);
    sweepErrors += tickets.errors.length;
    // Uploaded software parts lists, each about once a day.
    const software = await recheckSoftwareLists(supabase);
    if (software.checked + software.failed > 0) console.log(`Software lists: ${software.checked} checked, ${software.failed} couldn't be, ${software.told} alert(s) sent.`);
    for (const e of software.errors) console.error(`  - software lists: ${forPublicLog(e)}`);
    sweepErrors += software.errors.length;
  }

  // Alerts (phase 3) run even when the engine had an error for some account:
  // they read the events the engine did write, and their own watermark.
  const alerts = await runThreatAlerts(supabase, { dryRun, log: (line) => console.log(line) });
  if (alerts.skipped) console.log(`Threat Watch alerts: skipped (${alerts.skipped}).`);
  for (const e of alerts.errors) console.error(`  - alerts: ${forPublicLog(e)}`);
  let deliveryErrors = 0;
  if (!dryRun) {
    // A likelihood that jumped, or fix advice that changed, for threats already on someone's board.
    const changed = await runChangeAlerts(supabase);
    console.log(changed.skipped ? `Threat change alerts: skipped (${changed.skipped}).` : `Threat change alerts: ${changed.changes} recent change(s), ${changed.messagesSent} message(s) sent, ${changed.gaveUp} given up.`);
    for (const e of changed.errors) console.error(`  - change alerts: ${forPublicLog(e)}`);
    sweepErrors += changed.errors.length;
    // Fix deadlines that are close or missed, and accepted risks about to end.
    const deadlines = await runDeadlineReminders(supabase);
    console.log(deadlines.skipped ? `Deadline messages: skipped (${deadlines.skipped}).` : `Deadline messages: ${deadlines.due} due to be told, ${deadlines.messagesSent} message(s) sent.`);
    for (const e of deadlines.errors) console.error(`  - deadlines: ${forPublicLog(e)}`);
    sweepErrors += deadlines.errors.length;
    const deliveries = await runWebhookDeliveries(supabase, { worker: `threat-watch-${process.env.GITHUB_RUN_ID ?? "local"}` });
    if (!deliveries.skipped) console.log(`Webhook deliveries: ${deliveries.claimed} claimed, ${deliveries.succeeded} delivered, ${deliveries.retrying} to retry, ${deliveries.dead} given up.`);
    for (const e of deliveries.errors) console.error(`  - webhooks: ${forPublicLog(e)}`);
    deliveryErrors = deliveries.errors.length;
  }
  if (summary.errors.length > 0 || sweepErrors > 0 || alerts.errors.length > 0 || deliveryErrors > 0) process.exit(1);
}

main().catch((err) => {
  console.error("run-threat-watch failed:", (err as Error).message);
  process.exit(1);
});
