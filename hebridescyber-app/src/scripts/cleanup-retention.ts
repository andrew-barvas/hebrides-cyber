// Scheduled data-retention cleanup (docs/ENHANCEMENTS.md E-10) — deletes
// data past the windows already published on /privacy: scan results (12
// months), report PDFs in Blob Storage (90 days), contact enquiries (12
// months). Confirmed against docs/security.md's own caveat that these
// figures were "never verified against any actual legal or business
// requirement" before being approved for automation. Audit log entries go
// after 12 months too (src/lib/auditRetention.ts).
//
// Run by .github/workflows/data-retention-cleanup.yml directly against
// Supabase, matching src/scripts/generate-weekly-newsletter.ts's pattern
// rather than an HTTP route — same execution-ceiling risk already fixed
// twice for daily-blog/weekly-newsletter (E-11 applies the same fix a third
// time, to the monthly digest).
//
// This job does NOT delete `scans` rows or touch account/subscription
// data — only the heavier payloads (`scan_results`, PDFs, enquiries) that
// /privacy actually promises a retention window for. Deleting a whole
// customer account is a separate, human-confirmed action — see
// src/scripts/erase-user-data.ts.
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... [AZURE_STORAGE_CONNECTION_STRING=...] \
//     npx tsx src/scripts/cleanup-retention.ts

import { createScriptSupabase } from "../lib/scriptSupabase";
import { SCREENSHOT_CONTAINER, SCREENSHOT_RETENTION_DAYS } from "../lib/estateScreenshots";
import { applyPhishingRetention } from "../lib/phishing/retention";
import { applyThreatWatchRetention } from "../lib/threatWatch/retention";
import { WAITING_DAYS, deleteOldWaiting } from "../lib/siemWaiting";
import { deleteExpiredPages } from "../lib/oncallWaiting";
import { deleteExpiredChatAlerts } from "../lib/chatWaiting";
import { deleteExpiredEmails } from "../lib/emailWaiting";
import { isMissingSchemaError } from "../lib/dbErrors";
import { applyEngagementRetention } from "../lib/engagementHandling";
import { AUDIT_LOG_RETENTION_DAYS, deleteOldAuditLogs } from "../lib/auditRetention";
import { DEVICE_HISTORY_RETENTION_DAYS } from "../lib/deviceAgent/history";
import { SIGN_IN_DAYS } from "../lib/signInAge";
import { deleteOldSignInChecks, SIGN_IN_CHECK_RETENTION_DAYS } from "../lib/signInChecks";
import { deleteOldSignIns } from "../lib/signInRetention";
import { TRIAL_SITE_RETENTION_DAYS, deleteOldTrialSites } from "../lib/trial";
import { deleteExpiredIdempotencyKeys } from "../lib/idempotency";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { readSealCopy, sealAndCheckAuditLog } from "../lib/auditSeal";
import { forPublicLog } from "../lib/publicLog";
import { deleteOldNotices, NOTICE_RETENTION_DAYS } from "../lib/notices";

export const SCAN_RESULTS_RETENTION_DAYS = 365;
export const CONTACT_ENQUIRIES_RETENTION_DAYS = 365;
export const REPORT_PDF_RETENTION_DAYS = 90;
/** Asset register history (docs/ASSET-REGISTER.md §12): 13 months. Assets themselves are kept while the account exists. */
export const ASSET_EVENTS_RETENTION_DAYS = 396;

function cutoffIso(days: number): string {
  return new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
}

async function main() {
  const supabaseAdmin = createScriptSupabase();

  let hadError = false;

  const { data: deletedResults, error: resultsError } = await supabaseAdmin
    .from("scan_results")
    .delete()
    .lt("created_at", cutoffIso(SCAN_RESULTS_RETENTION_DAYS))
    .select("id");
  if (resultsError) {
    console.error("[retention] scan_results cleanup failed:", resultsError.message);
    hadError = true;
  } else {
    console.log(
      `[retention] deleted ${deletedResults?.length ?? 0} scan_results row(s) older than ${SCAN_RESULTS_RETENTION_DAYS} days.`
    );
  }

  // What rechecks read (migration 100): the same 12 months. Before the migration there is nothing to delete.
  const { data: deletedReads, error: readsError } = await supabaseAdmin
    .from("version_reads")
    .delete()
    .lt("read_at", cutoffIso(SCAN_RESULTS_RETENTION_DAYS))
    .select("scan_id");
  if (readsError && !isMissingSchemaError(readsError)) {
    console.error("[retention] version_reads cleanup failed:", readsError.message);
    hadError = true;
  } else if (!readsError) {
    console.log(`[retention] deleted ${deletedReads?.length ?? 0} version_reads row(s) older than ${SCAN_RESULTS_RETENTION_DAYS} days.`);
  }

  const { data: deletedEnquiries, error: enquiriesError } = await supabaseAdmin
    .from("contact_enquiries")
    .delete()
    .lt("created_at", cutoffIso(CONTACT_ENQUIRIES_RETENTION_DAYS))
    .select("id");
  if (enquiriesError) {
    console.error("[retention] contact_enquiries cleanup failed:", enquiriesError.message);
    hadError = true;
  } else {
    console.log(
      `[retention] deleted ${deletedEnquiries?.length ?? 0} contact_enquiries row(s) older than ${CONTACT_ENQUIRIES_RETENTION_DAYS} days.`
    );
  }

  const blobResult = await cleanupOldReportBlobs(REPORT_PDF_RETENTION_DAYS);
  if (!blobResult.ok) hadError = true;

  // Estate screenshots (src/lib/estateScreenshots.ts), same mechanism.
  const shotResult = await cleanupOldReportBlobs(SCREENSHOT_RETENTION_DAYS, SCREENSHOT_CONTAINER);
  if (!shotResult.ok) hadError = true;

  // Phishing awareness (migration 089): recipient emails and events after 12
  // months, keeping each campaign's aggregate summary.
  const phishing = await applyPhishingRetention(supabaseAdmin);
  for (const e of phishing.errors) console.error("[retention] phishing:", forPublicLog(e));
  console.log(
    `[retention] phishing: summarised ${phishing.summarised} campaign(s), cleared ${phishing.campaignsCleared}, deleted ${phishing.assignmentsDeleted} closed training assignment(s).`
  );
  if (!phishing.ok) hadError = true;

  // Threat Watch (migrations 092/093/094): finished evaluation jobs after 14
  // days, closed exposures and their history after 12 months, webhook
  // deliveries after 30 days.
  const threats = await applyThreatWatchRetention(supabaseAdmin);
  for (const e of threats.errors) console.error("[retention] threat watch:", forPublicLog(e));
  console.log(`[retention] threat watch: deleted ${threats.jobsDeleted} finished job(s), ${threats.exposuresDeleted} closed exposure(s), ${threats.deliveriesDeleted} old webhook deliver(ies) and ${threats.viewsDeleted} saved view(s) whose maker has left.`);
  if (threats.errors.length > 0) hadError = true;

  // Asset register history (migration 095). Before the migration there is nothing to delete.
  const { data: deletedEvents, error: eventsError } = await supabaseAdmin
    .from("asset_events")
    .delete()
    .lt("at", cutoffIso(ASSET_EVENTS_RETENTION_DAYS))
    .select("id");
  if (eventsError && !isMissingSchemaError(eventsError)) {
    console.error("[retention] asset_events cleanup failed:", eventsError.message);
    hadError = true;
  } else if (!eventsError) {
    console.log(`[retention] deleted ${deletedEvents?.length ?? 0} asset_events row(s) older than ${ASSET_EVENTS_RETENTION_DAYS} days.`);
  }

  // Each device's daily status (migration 157). Before the migration there is nothing to delete.
  const { count: deletedDays, error: daysError } = await supabaseAdmin
    .from("agent_device_days")
    .delete({ count: "exact" })
    .lt("day", cutoffIso(DEVICE_HISTORY_RETENTION_DAYS).slice(0, 10));
  if (daysError && !isMissingSchemaError(daysError)) {
    console.error("[retention] agent_device_days cleanup failed:", daysError.message);
    hadError = true;
  } else if (!daysError) {
    console.log(`[retention] deleted ${deletedDays ?? 0} agent_device_days row(s) older than ${DEVICE_HISTORY_RETENTION_DAYS} days.`);
  }

  // Exploit engagements (migration 113): passwords and keys once the engagement
  // has ended, and evidence on the date agreed for each one.
  const engagements = await applyEngagementRetention(supabaseAdmin);
  for (const e of engagements.errors) console.error("[retention] engagements:", forPublicLog(e));
  console.log(`[retention] engagements: erased ${engagements.secretsErased} secret(s) and deleted evidence from ${engagements.evidenceDeleted} record(s).`);
  if (engagements.errors.length > 0) hadError = true;

  // Sign-ins past their 30 days (migration 156).
  const signIns = await deleteOldSignIns(supabaseAdmin);
  if (signIns.error) {
    console.error("[retention] old sign-ins cleanup failed:", signIns.error);
    hadError = true;
  } else {
    console.log(`[retention] removed ${signIns.deleted} sign-in(s) older than ${SIGN_IN_DAYS} days.`);
  }

  // Which browser each sign-in came from (migration 206).
  const signInChecks = await deleteOldSignInChecks(supabaseAdmin);
  if (signInChecks.error) {
    console.error("[retention] sign_in_checks cleanup failed:", signInChecks.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${signInChecks.deleted} sign_in_checks row(s) older than ${SIGN_IN_CHECK_RETENTION_DAYS} days.`);
  }

  // Which websites have had a free trial (migration 160).
  const trialSites = await deleteOldTrialSites(supabaseAdmin);
  if (trialSites.error) {
    console.error("[retention] trial_sites cleanup failed:", trialSites.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${trialSites.deleted} trial_sites row(s) older than ${TRIAL_SITE_RETENTION_DAYS} days.`);
  }

  // Idempotency keys past their 24 hours (migration 182).
  const idempotency = await deleteExpiredIdempotencyKeys(supabaseAdmin);
  if (idempotency.error) {
    console.error("[retention] api_idempotency_keys cleanup failed:", idempotency.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${idempotency.deleted} expired api_idempotency_keys row(s).`);
  }

  // Events a customer's monitoring system never accepted (migration 212).
  const waiting = await deleteOldWaiting(supabaseAdmin);
  if (waiting.error) {
    console.error("[retention] siem_waiting cleanup failed:", waiting.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${waiting.deleted} siem_waiting row(s) older than ${WAITING_DAYS} days.`);
  }

  // Pages an on-call service never accepted (migration 214).
  const pages = await deleteExpiredPages(supabaseAdmin);
  if (pages.error) {
    console.error("[retention] oncall_waiting cleanup failed:", pages.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${pages.deleted} expired oncall_waiting row(s).`);
  }

  // Alerts a Slack or Teams channel never accepted (migration 216).
  const chat = await deleteExpiredChatAlerts(supabaseAdmin);
  if (chat.error) {
    console.error("[retention] chat_waiting cleanup failed:", chat.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${chat.deleted} expired chat_waiting row(s).`);
  }

  // Emails our provider never accepted (migration 218).
  const mail = await deleteExpiredEmails(supabaseAdmin);
  if (mail.error) {
    console.error("[retention] email_waiting cleanup failed:", mail.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${mail.deleted} expired email_waiting row(s).`);
  }

  // The notices list in the app (migration 188).
  const notices = await deleteOldNotices(supabaseAdmin);
  if (notices.error) {
    console.error("[retention] notices cleanup failed:", notices.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${notices.deleted} notices row(s) older than ${NOTICE_RETENTION_DAYS} days.`);
  }

  const audit = await deleteOldAuditLogs(supabaseAdmin);
  if (audit.error) {
    console.error("[retention] audit_logs cleanup failed:", audit.error);
    hadError = true;
  } else {
    console.log(`[retention] deleted ${audit.deleted} audit_logs row(s) older than ${AUDIT_LOG_RETENTION_DAYS} days.`);
  }

  // After the deletions, so the check sees the log as it now stands (migration 151).
  // AUDIT_SEAL_FILE holds the last seal, kept between runs outside the database.
  const sealFile = process.env.AUDIT_SEAL_FILE;
  const seal = await sealAndCheckAuditLog(supabaseAdmin, sealFile && existsSync(sealFile) ? readSealCopy(readFileSync(sealFile, "utf8")) : null);
  if (sealFile && seal.keep) writeFileSync(sealFile, JSON.stringify(seal.keep));
  for (const line of seal.lines) (seal.ok ? console.log : console.error)(`[retention] ${line}`);
  if (!seal.ok) hadError = true;

  if (hadError) process.exit(1);
}

/**
 * Deletes report PDFs in the "reports" Blob Storage container older than
 * `retentionDays`, using each blob's own createdOn/lastModified timestamp —
 * no DB join needed since generate-report.ts names blobs `report-{scanId}.pdf`
 * with no separate metadata table. Resolves { ok: true, deleted: 0 } rather
 * than failing when Blob Storage isn't configured or the container doesn't
 * exist yet, matching this codebase's convention of degrading gracefully on
 * an unset optional integration.
 */
export async function cleanupOldReportBlobs(retentionDays: number, containerName = "reports"): Promise<{ ok: boolean; deleted: number }> {
  const connectionString = process.env.AZURE_STORAGE_CONNECTION_STRING;
  if (!connectionString) {
    console.log("[retention] AZURE_STORAGE_CONNECTION_STRING not set — skipping PDF report cleanup.");
    return { ok: true, deleted: 0 };
  }

  try {
    const { BlobServiceClient } = await import("@azure/storage-blob");
    const blobService = BlobServiceClient.fromConnectionString(connectionString);
    const container = blobService.getContainerClient(containerName);

    if (!(await container.exists())) {
      console.log(`[retention] "${containerName}" container does not exist yet — nothing to clean up.`);
      return { ok: true, deleted: 0 };
    }

    const cutoff = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    let deleted = 0;

    for await (const blob of container.listBlobsFlat()) {
      const createdOn = blob.properties.createdOn ?? blob.properties.lastModified;
      if (createdOn && createdOn.getTime() < cutoff) {
        await container.deleteBlob(blob.name);
        deleted += 1;
      }
    }

    console.log(`[retention] deleted ${deleted} blob(s) from "${containerName}" older than ${retentionDays} days.`);
    return { ok: true, deleted };
  } catch (err) {
    console.error(`[retention] "${containerName}" cleanup failed:`, (err as Error).message);
    return { ok: false, deleted: 0 };
  }
}

main().catch((err) => {
  console.error("cleanup-retention failed:", err);
  process.exit(1);
});
