// Weekly email to us listing the Lookout reports that are late or due soon
// (src/lib/lookoutReportDue.ts). Run by .github/workflows/lookout-reports-due.yml.
// Its log is public: it prints counts only, never who the customers are.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... RESEND_API_KEY=... [CONTACT_EMAIL=...] npm run lookout:reports-due
import { sendEmail } from "../lib/email";
import { dueReportsEmail, loadDueReports } from "../lib/lookoutReportDue";
import { createScriptSupabase } from "../lib/scriptSupabase";

async function main() {
  const site = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const mail = dueReportsEmail(await loadDueReports(createScriptSupabase()), `${site}/admin`);
  if (!mail) {
    console.log("No Lookout reports are late or due soon.");
    return;
  }
  const sent = await sendEmail({ to: process.env.CONTACT_EMAIL || "admin@hebridescyber.co.uk", ...mail });
  if (!sent.ok) {
    console.error(`Lookout reports are due but the reminder could not be sent: ${sent.error}`);
    process.exit(1);
  }
  console.log(`Reminder sent: ${mail.subject}.`);
}

main().catch((err) => {
  console.error("remind-lookout-reports failed:", err);
  process.exit(1);
});
