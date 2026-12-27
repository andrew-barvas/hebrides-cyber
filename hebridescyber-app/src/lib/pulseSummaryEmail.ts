// The one-page Pulse summary (pulseSummaryPdf.ts), emailed each month to people
// who don't sign in (PU-05, docs/PULSE.md). The page and its figures are the
// ones the Overview's button gives; this only decides when to send it, and to
// whom: a scheduled_reports row with kind 'board' (migration 152).
//
// The PDF has no tags for a screen reader, so the email is the same page as
// text. Counts only: no finding, site name or evidence leaves the account.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "./email";
import { renderHtmlPdf } from "./htmlPdf";
import { loadPulse } from "./pulse";
import { loadPulseTrend } from "./pulseHistory";
import { renderPulseSummaryHtml, SUMMARY_CHANGE_DAYS, summaryFileName } from "./pulseSummaryPdf";
import { deliverReportEmail, markReportSent, type PlanCheck, type ReportDelivery, type ScheduledReport, type SendReportEmail } from "./scheduledReports";

export type SummaryEmailOutcome = { kind: "not_entitled" } | { kind: "no_sites" } | { kind: "undelivered"; failed: ReportDelivery["failed"] } | ({ kind: "sent" } & ReportDelivery);

export type SummaryEmailDeps = {
  siteUrl: string;
  send: SendReportEmail;
  planCheck: (ownerId: string) => Promise<PlanCheck>;
  now?: Date;
  loadPulse?: typeof loadPulse;
  loadTrend?: typeof loadPulseTrend;
};

/**
 * One due summary, start to finish. Throws, leaving it due for the next run,
 * when the plan, sites or findings couldn't be read: it comes once a month, so
 * a page without them isn't worth sending. Anything less is said on the page.
 */
export async function runDueSummaryEmail(sb: SupabaseClient, report: ScheduledReport, deps: SummaryEmailDeps): Promise<SummaryEmailOutcome> {
  const now = deps.now ?? new Date();
  const plan = await deps.planCheck(report.owner);
  if (plan === "error") throw new Error("Could not check the owner's plan");
  if (plan === "denied") return { kind: "not_entitled" };

  const [pulse, trend, profile] = await Promise.all([
    (deps.loadPulse ?? loadPulse)(sb, report.owner, now, { changeDays: SUMMARY_CHANGE_DAYS }),
    // Only a comparison and a name: the page is still worth sending without them.
    (deps.loadTrend ?? loadPulseTrend)(sb, report.owner, now).catch((err: Error) => {
      console.error("[summary email] trend could not be read:", err.message);
      return null;
    }),
    sb.from("users").select("company_name").eq("id", report.owner).maybeSingle(),
  ]);
  if (pulse.sites?.monitored === 0) return { kind: "no_sites" };
  if (!pulse.sites || !pulse.findings) throw new Error("The sites or findings could not be read");
  if (profile.error) console.error("[summary email] company name could not be read:", profile.error.message);
  const company = (profile.data as { company_name: string | null } | null)?.company_name?.trim() || null;

  const page = renderPulseSummaryHtml({ pulse, trend, company });
  const why = `<p>The same page is attached as a PDF. Someone with a Hebrides Cyber account set this up to reach you each month, and can stop it under <a href="${escapeHtml(deps.siteUrl)}/dashboard/integrations">Integrations</a>.</p>`;
  const email = {
    subject: `Monthly security summary${company ? `: ${company}` : ""}`,
    html: page.replace("</body>", () => `${why}</body>`),
    attachments: [{ filename: summaryFileName(pulse.generatedAt), content: await renderHtmlPdf(page) }],
  };
  const delivery = await deliverReportEmail(report.recipients, email, deps.send);
  if (delivery.delivered.length === 0) return { kind: "undelivered", failed: delivery.failed };
  await markReportSent(sb, report.id, report.frequency, now, report.next_due);
  return { kind: "sent", ...delivery };
}
