// Daily reminders to customers: certificates about to run out
// (src/lib/certificateReminders.ts), findings that fell due or overdue today
// (src/lib/slaDaily.ts), fixed penetration-test findings seen again
// (src/lib/testFindingReturns.ts), dates coming up in a penetration test
// (src/lib/engagementReminders.ts) or agreed after one
// (src/lib/fixDateReminders.ts), devices that have stopped reporting
// (src/lib/deviceAgent/quietDevices.ts), devices with a new problem
// (src/lib/deviceAgent/postureAlerts.ts), API keys about to end
// (src/lib/apiKeyReminders.ts), Cyber Essentials certificates about to end
// (src/lib/ceRenewalReminders.ts), team access reviews that are due
// (src/lib/accessReview.ts) and suppliers that need a look
// (src/lib/suppliers/reminders.ts). Run by .github/workflows/due-reminders.yml. Its log is
// public: counts only.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... RESEND_API_KEY=... npm run reminders:due
import { sendAccessReviewReminders } from "../lib/accessReview";
import { sendApiKeyReminders } from "../lib/apiKeyReminders";
import { sendCeRenewalReminders } from "../lib/ceRenewalReminders";
import { sendCertificateReminders } from "../lib/certificateReminders";
import { sendQuietDeviceNotices } from "../lib/deviceAgent/quietDevices";
import { sendPostureAlerts } from "../lib/deviceAgent/postureAlerts";
import { sendEngagementReminders } from "../lib/engagementReminders";
import { sendFixDateReminders } from "../lib/fixDateReminders";
import { filterConsole, forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { sendDailySlaAlerts } from "../lib/slaDaily";
import { sendSupplierReminders } from "../lib/suppliers/reminders";
import { alertReturnedFindings } from "../lib/testFindingReturns";

filterConsole();

async function main() {
  const db = createScriptSupabase();
  // Each on its own, so one failing doesn't stop the others.
  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL;
  const [certs, sla, returned, quiet, posture, fixDates, keys, reviews, tests, renewals, suppliers] = await Promise.allSettled([sendCertificateReminders(db, { siteUrl }), sendDailySlaAlerts(db), alertReturnedFindings(db), sendQuietDeviceNotices(db, { siteUrl }), sendPostureAlerts(db, { siteUrl }), sendFixDateReminders(db), sendApiKeyReminders(db, { siteUrl }), sendAccessReviewReminders(db, { siteUrl }), sendEngagementReminders(db), sendCeRenewalReminders(db, { siteUrl }), sendSupplierReminders(db, { siteUrl })]);
  const errors: string[] = [];
  if (certs.status === "fulfilled") {
    console.log(`Certificates: ${certs.value.sites} sites, ${certs.value.unanswered} didn't answer, ${certs.value.sent} accounts reminded.`);
    errors.push(...certs.value.errors);
  } else errors.push(`Certificates: ${(certs.reason as Error).message}`);
  if (sla.status === "fulfilled") {
    console.log(`Overdue findings: ${sla.value.sites} sites checked.`);
    errors.push(...sla.value.errors);
  } else errors.push(`Overdue findings: ${(sla.reason as Error).message}`);
  if (returned.status === "fulfilled") {
    console.log(`Fixed test findings: ${returned.value.accounts} accounts checked, ${returned.value.returned} seen again, ${returned.value.sent} accounts told.`);
    errors.push(...returned.value.errors);
  } else errors.push(`Fixed test findings: ${(returned.reason as Error).message}`);
  if (quiet.status === "fulfilled") {
    console.log(`Quiet devices: ${quiet.value.quiet} gone quiet, ${quiet.value.sent} accounts told.`);
    errors.push(...quiet.value.errors);
  } else errors.push(`Quiet devices: ${(quiet.reason as Error).message}`);
  if (posture.status === "fulfilled") {
    console.log(`Device protection: ${posture.value.devices} devices with something new, ${posture.value.sent} accounts told.`);
    errors.push(...posture.value.errors);
  } else errors.push(`Device protection: ${(posture.reason as Error).message}`);
  if (fixDates.status === "fulfilled") {
    console.log(`Agreed fix dates: ${fixDates.value.tests} tests checked, ${fixDates.value.sent} reminders sent.`);
    errors.push(...fixDates.value.errors);
  } else errors.push(`Agreed fix dates: ${(fixDates.reason as Error).message}`);
  if (keys.status === "fulfilled") {
    console.log(`API keys: ${keys.value.keys} ending or ended, ${keys.value.sent} accounts told.`);
    errors.push(...keys.value.errors);
  } else errors.push(`API keys: ${(keys.reason as Error).message}`);
  if (reviews.status === "fulfilled") {
    console.log(`Team access reviews: ${reviews.value.due} due, ${reviews.value.sent} accounts told.`);
    errors.push(...reviews.value.errors);
  } else errors.push(`Team access reviews: ${(reviews.reason as Error).message}`);
  if (tests.status === "fulfilled") {
    console.log(`Penetration tests: ${tests.value.tests} looked at, ${tests.value.sent} reminders sent.`);
    errors.push(...tests.value.errors);
  } else errors.push(`Penetration tests: ${(tests.reason as Error).message}`);
  if (renewals.status === "fulfilled") {
    console.log(`Cyber Essentials renewals: ${renewals.value.due} due, ${renewals.value.sent} accounts told.`);
    errors.push(...renewals.value.errors);
  } else errors.push(`Cyber Essentials renewals: ${(renewals.reason as Error).message}`);
  if (suppliers.status === "fulfilled") {
    console.log(`Suppliers: ${suppliers.value.due} need a look, ${suppliers.value.sent} accounts told.`);
    errors.push(...suppliers.value.errors);
  } else errors.push(`Suppliers: ${(suppliers.reason as Error).message}`);
  for (const e of errors) console.error(forPublicLog(e));
  if (errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("send-due-reminders failed:", err);
  process.exit(1);
});
