// Daily email to us listing the Threat Watch drafts due for review
// (src/lib/threatWatch/draftQueue.ts). Run by .github/workflows/threat-drafts-due.yml.
// Its log is public: it prints counts only, never which flaws are waiting.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... RESEND_API_KEY=... [CONTACT_EMAIL=...] npm run threats:drafts-due
import { sendEmail } from "../lib/email";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { draftQueueEmail, loadDraftQueue } from "../lib/threatWatch/draftQueue";

async function main() {
  const site = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const mail = draftQueueEmail(await loadDraftQueue(createScriptSupabase()), `${site}/admin`);
  if (!mail) {
    console.log("No Threat Watch drafts are due for review.");
    return;
  }
  const sent = await sendEmail({ to: process.env.CONTACT_EMAIL || "admin@hebridescyber.co.uk", ...mail });
  if (!sent.ok) {
    console.error(`Drafts are due for review but the reminder could not be sent: ${sent.error}`);
    process.exit(1);
  }
  console.log(`Reminder sent: ${mail.subject}.`);
}

main().catch((err) => {
  console.error("remind-threat-drafts failed:", err);
  process.exit(1);
});
