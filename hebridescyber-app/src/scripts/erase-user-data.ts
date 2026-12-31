// Erases one customer's account and all data derived from it — the
// operator-run half of the GDPR erasure commitment (/privacy: actioned within
// 30 days). The customer-facing half, src/pages/api/account/request-deletion.ts,
// records the request in deletion_requests (migration 048) and emails you;
// src/scripts/check-deletion-requests.ts reminds you daily as the deadline
// nears. Nothing is deleted until you run this deliberately.
//
// Defaults to a DRY RUN: looks the account up, reports what would happen,
// and exits without touching anything. Pass --confirm to execute. This is
// irreversible — there is no undo once the auth user is deleted.
//
// What --confirm does, in order (see accountErasure.ts's eraseAccount):
//   1. Cancels the Stripe subscription, if one is still billing, so an
//      erased customer isn't charged again. Refunds stay a decision for the
//      Stripe Dashboard. Pass --keep-stripe-subscription to leave billing
//      untouched (for example when it was already handled by hand).
//   2. Deletes report PDFs from the "reports" Blob Storage container.
//   3. Clears the person from the audit log: what happened and when is kept,
//      who they were is not (migration 099's clear_audit_identity()).
//   4. Deletes the auth user; ON DELETE CASCADE removes public.users, scans,
//      scan_results, monitored_targets, subscriptions and every other table
//      keyed to the user.
//   5. Marks the pending deletion request completed.
// If it stops part-way, fix the cause and run the same command again.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... [STRIPE_SECRET_KEY=...] [AZURE_STORAGE_CONNECTION_STRING=...] \
//     npm run account:erase -- <email or user id> [--confirm] [--keep-stripe-subscription]

import { createScriptSupabase } from "../lib/scriptSupabase";
import { deleteOwnerScreenshotFiles } from "../lib/engagementScreenshots";
import { deleteOwnerFindingFiles } from "../lib/findingFiles";
import { cancelSubscriptionOnce, deleteOwnerBlobs, eraseAccount, findAccount, planErasure } from "../lib/accountErasure";
import { SCREENSHOT_CONTAINER } from "../lib/estateScreenshots";
import { getStripe } from "../lib/stripeClient";
import { deleteOwnerDocumentFiles } from "../lib/trustDocuments";

async function main() {
  const args = process.argv.slice(2);
  const target = args.find((a) => !a.startsWith("--"));
  const confirm = args.includes("--confirm");
  const keepStripe = args.includes("--keep-stripe-subscription");

  if (!target) {
    console.error("Usage: npm run account:erase -- <email or user id> [--confirm] [--keep-stripe-subscription]");
    process.exit(1);
  }

  const supabaseAdmin = createScriptSupabase();

  const account = await findAccount(supabaseAdmin, target);
  if (!account) {
    console.error(`No user found for ${target}.`);
    process.exit(1);
  }

  const plan = await planErasure(supabaseAdmin, account);
  console.log(`User: ${account.email ?? "(no email)"} (${account.id})`);
  console.log(`Scans to remove: ${plan.scanIds.length}`);
  console.log(`Audit log entries to clear of this person: ${plan.auditEntries}`);
  if (plan.pendingRequest) {
    console.log(`Deletion requested ${plan.pendingRequest.requestedAt}, due by ${plan.pendingRequest.dueAt}.`);
  }
  if (plan.stripeToCancel) {
    if (keepStripe) {
      console.log(`Stripe subscription ${plan.stripeToCancel} (${plan.subscription?.plan}, ${plan.subscription?.status}) will be LEFT RUNNING (--keep-stripe-subscription).`);
    } else {
      console.log(`Stripe subscription ${plan.stripeToCancel} (${plan.subscription?.plan}, ${plan.subscription?.status}) will be cancelled immediately. Decide any refund in the Stripe Dashboard.`);
      if (!process.env.STRIPE_SECRET_KEY) {
        console.error("STRIPE_SECRET_KEY is not set: set it, or pass --keep-stripe-subscription if billing is already dealt with.");
        process.exit(1);
      }
    }
  }

  if (!confirm) {
    console.log("\nDry run only — nothing deleted. Re-run with --confirm to execute.");
    return;
  }

  const result = await eraseAccount(supabaseAdmin, plan, {
    cancelStripeSubscription: keepStripe
      ? undefined
      : (id) => cancelSubscriptionOnce(getStripe(), id),
    deleteReportBlobs,
    deleteStoredImages: async (ownerId) => (await deleteOwnerScreenshotFiles(supabaseAdmin, ownerId)) + (await deleteOwnerFindingFiles(supabaseAdmin, ownerId)) + (await deleteStoredImages(ownerId)),
    deleteTrustDocuments: (ownerId) => deleteOwnerDocumentFiles(supabaseAdmin, ownerId),
  });

  if (result.stripeCancelled) console.log(`Cancelled Stripe subscription ${plan.stripeToCancel}.`);
  console.log(`Deleted ${result.reportsDeleted} report PDF(s)${result.reportsSkipped ? " (Blob Storage not configured — skipped)" : ""}.`);
  if (result.trustDocumentsDeleted) console.log(`Deleted ${result.trustDocumentsDeleted} profile document file(s).`);
  if (result.imagesDeleted) console.log(`Deleted ${result.imagesDeleted} logo and screenshot file(s).`);
  console.log(`Deleted auth user ${account.id} — cascading deletes removed all related rows.`);
  console.log(`Cleared ${result.auditEntriesCleared} audit log entr${result.auditEntriesCleared === 1 ? "y" : "ies"} of this person.`);
  const warnings = [result.auditWarning, result.ledgerWarning].filter(Boolean);
  if (warnings.length) {
    for (const w of warnings) console.error(w);
    process.exit(1);
  }
}

async function deleteReportBlobs(scanIds: string[]): Promise<{ deleted: number; skipped: boolean }> {
  const connectionString = process.env.AZURE_STORAGE_CONNECTION_STRING;
  if (!connectionString || scanIds.length === 0) return { deleted: 0, skipped: !connectionString };

  const { BlobServiceClient } = await import("@azure/storage-blob");
  const blobService = BlobServiceClient.fromConnectionString(connectionString);
  const container = blobService.getContainerClient("reports");
  if (!(await container.exists())) return { deleted: 0, skipped: false };

  let deleted = 0;
  for (const scanId of scanIds) {
    const blob = container.getBlockBlobClient(`report-${scanId}.pdf`);
    if (await blob.exists()) {
      await blob.delete();
      deleted += 1;
    }
  }
  return { deleted, skipped: false };
}

async function deleteStoredImages(ownerId: string): Promise<number> {
  const connectionString = process.env.AZURE_STORAGE_CONNECTION_STRING;
  if (!connectionString) return 0; // said by the report PDFs line
  const { BlobServiceClient } = await import("@azure/storage-blob");
  const service = BlobServiceClient.fromConnectionString(connectionString);
  const logos = service.getContainerClient(process.env.AZURE_STORAGE_CONTAINER ?? "public");
  const screenshots = service.getContainerClient(SCREENSHOT_CONTAINER);
  return (await deleteOwnerBlobs(logos, "branding/", ownerId)) + (await deleteOwnerBlobs(screenshots, "", ownerId));
}

main().catch((err) => {
  console.error("erase-user-data failed:", err);
  process.exit(1);
});
