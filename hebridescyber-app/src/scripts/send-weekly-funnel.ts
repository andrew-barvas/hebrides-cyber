// Monday email to us: last week's free checks, sign-ups, first proofs and first
// payments (src/lib/weeklyFunnel.ts), and phone use (src/lib/phoneUse.ts). Run by .github/workflows/weekly-funnel.yml.
// Its log is public, so it never prints the figures.
//
// Run with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... RESEND_API_KEY=... [CONTACT_EMAIL=...] npm run funnel:weekly
import { sendEmail } from "../lib/email";
import { countPhoneUse, loadPhoneUse, phoneUseHtml } from "../lib/phoneUse";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { funnelEmail, loadWeeklyFunnel } from "../lib/weeklyFunnel";

async function main() {
  const site = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const sb = createScriptSupabase();
  // A failed count still lets the email go, saying so, and fails the run after it.
  const phone = await countPhoneUse(sb).then(() => loadPhoneUse(sb)).catch((err: Error) => {
    console.error(err.message);
    return null;
  });
  const mail = funnelEmail(await loadWeeklyFunnel(sb), `${site}/admin`, phoneUseHtml(phone));
  const sent = await sendEmail({ to: process.env.CONTACT_EMAIL || "admin@hebridescyber.co.uk", ...mail });
  if (!sent.ok) {
    console.error(`The weekly totals could not be sent: ${sent.error}`);
    process.exit(1);
  }
  console.log("Weekly totals sent.");
  if (phone === null) process.exit(1);
}

main().catch((err) => {
  console.error("send-weekly-funnel failed:", err);
  process.exit(1);
});
