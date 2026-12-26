// Daily reminders to customers: certificates about to run out
// (src/lib/certificateReminders.ts) findings that fell due or overdue today
// (src/lib/slaDaily.ts) and fixed penetration-test findings seen again
// (src/lib/testFindingReturns.ts). Run by .github/workflows/due-reminders.yml. Its log is
// public: counts only.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... RESEND_API_KEY=... npm run reminders:due
import { sendCertificateReminders } from "../lib/certificateReminders";
import { filterConsole, forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { sendDailySlaAlerts } from "../lib/slaDaily";
import { alertReturnedFindings } from "../lib/testFindingReturns";

filterConsole();

async function main() {
  const db = createScriptSupabase();
  // Each on its own, so one failing doesn't stop the others.
  const [certs, sla, returned] = await Promise.allSettled([sendCertificateReminders(db, { siteUrl: process.env.NEXT_PUBLIC_SITE_URL }), sendDailySlaAlerts(db), alertReturnedFindings(db)]);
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
  for (const e of errors) console.error(forPublicLog(e));
  if (errors.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("send-due-reminders failed:", err);
  process.exit(1);
});
