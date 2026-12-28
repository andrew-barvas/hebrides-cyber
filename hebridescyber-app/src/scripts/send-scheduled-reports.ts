// Sends due scheduled reports to their configured recipients.
// Run by .github/workflows/scheduled-reports.yml as a cron job.
// Five kinds share the table: scan reports (scheduledReports.ts), a report for
// one of an agency's clients (clientReports.ts), the monthly
// one-page summary for a board (pulseSummaryEmail.ts), Threat
// Watch reports (threatWatch/threatReportSchedule.ts) and the internal
// all-clients report (threatWatch/portfolioReport.ts), each sent by its own
// code so none is ever sent as another.
// Same direct-Supabase pattern as send-monthly-digest.ts — no HTTP hop.
//
// `--pdf-due-check` only reports whether this hour's run will render a PDF
// (step output `pdf_due`), so the workflow installs Chromium only then.
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/send-scheduled-reports.ts

import { appendFileSync } from "node:fs";
import { runDueClientReport } from "../lib/clientReports";
import { runDueSummaryEmail } from "../lib/pulseSummaryEmail";
import { createScriptSupabase } from "../lib/scriptSupabase";
import {
  FIX_FIRST_IN_REPORT,
  isReportDue,
  pdfReportDue,
  runDueReport,
  type PlanCheck,
  type ScheduledReport,
} from "../lib/scheduledReports";
import { sendEmail } from "../lib/email";
import { loadFixFirstList } from "../lib/estatePriority";
import { planGate, type PlanTier } from "../lib/planAccess";
import { readAllRows } from "../lib/pagedRead";
import { htmlToPdf } from "../lib/reportPdf";
import { THREAT_EXPOSURES_TIER, THREAT_PORTFOLIO_TIER } from "../lib/threatWatch/config";
import { runDuePortfolioReport, type PortfolioScheduleRow } from "../lib/threatWatch/portfolioReport";
import { runDueThreatReport, type ThreatScheduleRow } from "../lib/threatWatch/threatReportSchedule";
import { forPublicLog } from "../lib/publicLog";

function writeStepOutput(name: string, value: string) {
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
  console.log(`${name}=${value}`);
}

async function main() {
  const supabaseAdmin = createScriptSupabase();

  const read = await readAllRows<ScheduledReport>(() => supabaseAdmin.from("scheduled_reports").select("*").eq("enabled", true));
  const fetchErr = read.ok ? null : read.error;
  const allReports = read.ok ? read.rows : [];

  if (process.argv.includes("--pdf-due-check")) {
    // Fail open: on a failed read, install the browser and let the send step report the error.
    if (fetchErr) console.warn("Could not read scheduled reports for the PDF check:", fetchErr.message);
    writeStepOutput("pdf_due", String(fetchErr ? true : pdfReportDue(allReports, new Date())));
    return;
  }

  if (fetchErr) {
    console.error("Failed to fetch scheduled reports:", fetchErr.message);
    process.exit(1);
  }

  const now = new Date();
  const due = allReports.filter((r) => isReportDue(r.next_due, now));

  console.log(`Scheduled reports: ${allReports.length} total, ${due.length} due.`);

  let sent = 0;
  let skipped = 0;
  let lapsed = 0;
  const errors: string[] = [];
  const pdfFallbacks: string[] = [];

  // One plan lookup per owner and tier per run, however many reports they have.
  const plans = new Map<string, Promise<PlanCheck>>();
  const planAt = (tier: PlanTier) => (ownerId: string) => {
    const key = `${tier}:${ownerId}`;
    if (!plans.has(key)) plans.set(key, planGate(supabaseAdmin, ownerId, tier));
    return plans.get(key)!;
  };
  const planCheck = planAt("basic");
  let threatSent = 0;
  let threatSkipped = 0;
  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

  for (const report of due) {
    if (report.kind === "board") {
      try {
        const outcome = await runDueSummaryEmail(supabaseAdmin, report, { siteUrl, send: sendEmail, planCheck });
        if (outcome.kind === "not_entitled") lapsed++;
        else if (outcome.kind === "no_sites") skipped++;
        else {
          for (const f of outcome.failed) errors.push(`Board summary ${report.id}: not delivered to ${f.recipient} (${f.error})`);
          if (outcome.kind === "sent") sent++;
        }
      } catch (err) {
        errors.push(`Board summary ${report.id}: ${err instanceof Error ? err.message : String(err)}`);
      }
      continue;
    }
    if (report.kind === "client") {
      try {
        const outcome = await runDueClientReport(supabaseAdmin, report, { send: sendEmail, planCheck: planAt("agency") });
        if (outcome.kind === "skipped") {
          if (outcome.reason === "not_entitled") lapsed++;
          else skipped++;
          console.log(`  - Client report ${report.id}: skipped (${outcome.reason}), still due`);
        } else {
          for (const f of outcome.failed) errors.push(`Client report ${report.id}: not delivered to ${f.recipient} (${f.error})`);
          if (outcome.kind === "sent") sent++;
        }
      } catch (err) {
        errors.push(`Client report ${report.id}: ${err instanceof Error ? err.message : String(err)}`);
      }
      continue;
    }
    if (report.kind === "threat_portfolio") {
      try {
        const outcome = await runDuePortfolioReport(supabaseAdmin, report as unknown as PortfolioScheduleRow, { siteUrl, send: sendEmail, planCheck: planAt(THREAT_PORTFOLIO_TIER) });
        if (outcome.kind === "skipped") {
          threatSkipped++;
          console.log(`  - All-clients report ${report.id}: skipped (${outcome.reason}), still due`);
        } else if (outcome.kind === "undelivered") {
          errors.push(`All-clients report ${report.id}: not delivered to anyone, will retry (${outcome.failed.map((f) => `${f.recipient}: ${f.error}`).join("; ")})`);
        } else {
          threatSent++;
          for (const f of outcome.failed) errors.push(`All-clients report ${report.id}: not delivered to ${f.recipient} (${f.error})`);
          if (outcome.dropped.length > 0) console.log(`  - All-clients report ${report.id}: ${outcome.dropped.length} recipient(s) no longer on the account were left out`);
        }
      } catch (err) {
        errors.push(`All-clients report ${report.id}: ${err instanceof Error ? err.message : String(err)}`);
      }
      continue;
    }
    if (report.kind === "threat_watch") {
      try {
        const outcome = await runDueThreatReport(supabaseAdmin, report as unknown as ThreatScheduleRow, { siteUrl, send: sendEmail, planCheck: planAt(THREAT_EXPOSURES_TIER) });
        if (outcome.kind === "skipped") {
          threatSkipped++;
          console.log(`  - Threat Watch report ${report.id}: skipped (${outcome.reason}), still due`);
        } else if (outcome.kind === "undelivered") {
          errors.push(`Threat Watch report ${report.id}: not delivered to anyone, will retry (${outcome.failed.map((f) => `${f.recipient}: ${f.error}`).join("; ")})`);
        } else {
          threatSent++;
          for (const f of outcome.failed) errors.push(`Threat Watch report ${report.id}: not delivered to ${f.recipient} (${f.error})`);
          if (outcome.dropped.length > 0) console.log(`  - Threat Watch report ${report.id}: ${outcome.dropped.length} recipient(s) no longer on the account were left out`);
        }
      } catch (err) {
        errors.push(`Threat Watch report ${report.id}: ${err instanceof Error ? err.message : String(err)}`);
      }
      continue;
    }
    try {
      const outcome = await runDueReport(supabaseAdmin, report, {
        siteUrl,
        renderPdf: htmlToPdf,
        send: sendEmail,
        planCheck,
        loadFixFirst: (ownerId, host) => loadFixFirstList(supabaseAdmin, ownerId, { limit: FIX_FIRST_IN_REPORT, host }),
      });
      switch (outcome.kind) {
        case "not_entitled":
          lapsed++;
          break;
        case "no_sites":
          skipped++;
          break;
        case "undelivered":
          // Not marked sent: the next run retries. Without this a missing
          // RESEND_API_KEY would mark every report sent while mailing none.
          errors.push(`Report ${report.id}: not delivered to anyone, will retry (${outcome.failed.map((f) => `${f.recipient}: ${f.error}`).join("; ")})`);
          break;
        case "sent":
          sent++;
          for (const f of outcome.failed) errors.push(`Report ${report.id}: not delivered to ${f.recipient} (${f.error})`);
          if (outcome.pdfError) pdfFallbacks.push(`Report ${report.id}: PDF could not be generated, sent as CSV instead (${outcome.pdfError})`);
          break;
      }
    } catch (err) {
      errors.push(`Report ${report.id}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  console.log(
    `Scheduled reports: sent ${sent}, skipped ${skipped} (nothing to report), ${lapsed} skipped (no active paid plan), Threat Watch ${threatSent} sent and ${threatSkipped} skipped, ${errors.length} error(s), ${pdfFallbacks.length} PDF(s) sent as CSV.`,
  );
  for (const err of errors) console.error(`  - ${forPublicLog(err)}`);
  for (const fallback of pdfFallbacks) console.error(`  - ${forPublicLog(fallback)}`);

  // A PDF that fell back to CSV was still delivered, and its email says so, but
  // the run fails so a broken Chromium install is noticed rather than lasting.
  if (errors.length > 0 || pdfFallbacks.length > 0) process.exit(1);
}

main().catch((err) => {
  console.error("send-scheduled-reports failed:", err);
  process.exit(1);
});
