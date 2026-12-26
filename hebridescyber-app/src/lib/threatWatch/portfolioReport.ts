// The internal all-clients Threat Watch report (docs/THREAT-WATCH.md §3.8,
// E-80 phase 7b): every account the agency can see, against every published
// threat, as the portfolio page shows it (portfolio.ts). It is for the
// agency's own use, so it is kept apart from the client-ready report
// (reportBuilder.ts): its own route, file name and scheduled kind
// ('threat_portfolio'), no white-label branding, and every page of the PDF
// says it is internal.
//
// A scheduled one is checked again at every send: Threat Watch on, Agency on
// the account (THREAT_PORTFOLIO_TIER), the clients as the account can see them
// that day (a team it has left drops out), and the recipients still the
// account owner or on its team. A list of clients that can't be read fails
// the send and leaves it due, never a report with clients missing.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "../audit";
import { escapeHtml } from "../email";
import { loadAssignees } from "../findingAssignments";
import { renderHtmlPdf } from "../htmlPdf";
import { deliverReportEmail, dueAtNewFrequency, markReportSent, type PlanCheck, type ReportFrequency, type SendReportEmail } from "../scheduledReports";
import { threatWatchEnabled } from "./config";
import { loadPortfolio } from "./portfolio";
import { countText, overdueText, portfolioCsv, roleText, tallyText, tallyThreat, type Portfolio } from "./portfolioView";
import { checkRecipients, dbFailure, RECIPIENTS_MAX, type Failure } from "./threatReportSchedule";

export const INTERNAL_BANNER = "Internal: lists all your clients, not for sending to a client";
export const PORTFOLIO_SCHEDULE_MAX = 5;
export const PORTFOLIO_FORMATS = ["pdf", "csv"] as const;
export type PortfolioFormat = (typeof PORTFOLIO_FORMATS)[number];
const FREQUENCIES = ["daily", "weekly", "monthly"] as const;
/** The most clients and threats the PDF lists; the CSV has them all. */
const PDF_ROWS_MAX = 200;

const recipients = z
  .array(z.string().trim().toLowerCase().email().max(254))
  .min(1, "add at least one recipient")
  .max(RECIPIENTS_MAX, `at most ${RECIPIENTS_MAX} recipients`)
  .transform((v) => [...new Set(v)]);
export const portfolioScheduleCreateSchema = z.object({ format: z.enum(PORTFOLIO_FORMATS), frequency: z.enum(FREQUENCIES), recipients }).strict();
export const portfolioScheduleUpdateSchema = z
  .object({ format: z.enum(PORTFOLIO_FORMATS).optional(), frequency: z.enum(FREQUENCIES).optional(), recipients: recipients.optional(), enabled: z.boolean().optional() })
  .strict()
  .refine((v) => Object.keys(v).length > 0, "nothing to change");

// ---- The report -----------------------------------------------------------------------------------

const STYLE = `
body { font-family: Helvetica, Arial, sans-serif; color: #111111; font-size: 10px; }
h1 { font-size: 18px; margin: 0 0 4px 0; }
h2 { font-size: 13px; margin: 14px 0 6px 0; }
p { margin: 0 0 6px 0; }
.internal { color: #b31a1a; font-weight: bold; font-size: 11px; border: 1px solid #b31a1a; padding: 4px 6px; margin: 0 0 8px 0; }
.muted { color: #555555; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-weight: bold; border-bottom: 1px solid #999999; padding: 3px 4px; }
td { border-bottom: 1px solid #dddddd; padding: 3px 4px; }
`;

/** Pure: the report as HTML, for renderHtmlPdf. No branding: it is never sent to a client. */
export function portfolioReportHtml(p: Portfolio): string {
  const esc = escapeHtml;
  const day = p.generatedAt.slice(0, 10);
  const clients = p.clients.slice(0, PDF_ROWS_MAX);
  const threats = p.threats.slice(0, PDF_ROWS_MAX);
  const more = (n: number, of: string) => (n > PDF_ROWS_MAX ? `<p class="muted">And ${n - PDF_ROWS_MAX} more ${of}, in the CSV.</p>` : "");
  return [
    `<!doctype html><html><head><meta charset="utf-8"><title>Internal: Threat Watch across all your clients</title><style>${STYLE}</style></head><body>`,
    `<p class="internal">${esc(INTERNAL_BANNER)}.</p>`,
    `<h1>Threat Watch across all your clients</h1>`,
    `<p class="muted">${esc(day)}. ${p.clients.length} ${p.clients.length === 1 ? "account" : "accounts"}, ${p.threats.length} published ${p.threats.length === 1 ? "threat" : "threats"}. Each account shows what its own plan includes. "${esc("Couldn't check")}" is never a clean result, and nothing missing is counted as zero.</p>`,
    `<h2>Accounts, most in need first</h2>`,
    `<table><thead><tr><th>Account</th><th>Your access</th><th>Exposed</th><th>Possibly exposed</th><th>Couldn't check</th><th>Overdue</th><th>Threats exposed</th></tr></thead><tbody>`,
    ...clients.map(
      (c) =>
        `<tr><td>${esc(c.label)}</td><td>${esc(roleText(c))}</td><td>${esc(countText(c, (t) => t.exposed))}</td><td>${esc(countText(c, (t) => t.possibly))}</td><td>${esc(countText(c, (t) => t.couldntCheck + t.checkFailed))}</td><td>${esc(overdueText(c))}</td><td>${esc(countText(c, (t) => t.threatsExposed))}</td></tr>`
    ),
    `</tbody></table>`,
    more(p.clients.length, "accounts"),
    `<h2>Threats, most widespread first</h2>`,
    `<table><thead><tr><th>Threat</th><th>Severity</th><th>Across your accounts</th></tr></thead><tbody>`,
    ...threats.map((t) => `<tr><td>${esc(t.name)}</td><td>${esc(t.severity)}</td><td>${esc(tallyText(t, tallyThreat(t, p.clients)))}</td></tr>`),
    `</tbody></table>`,
    more(p.threats.length, "threats"),
    `</body></html>`,
  ].join("\n");
}

export type PortfolioFile = { filename: string; content: Buffer; contentType: string };

/** The report as a file. A list of clients that couldn't be read is refused: a file outlives any warning. */
export async function renderPortfolioReport(p: Portfolio, format: PortfolioFormat, opts: { renderPdf?: (html: string, banner: string) => Promise<Buffer> } = {}): Promise<PortfolioFile> {
  if (!p.clientsRead) throw new Error("could not read the list of clients");
  const day = p.generatedAt.slice(0, 10);
  if (format === "csv") return { filename: `internal-threat-watch-all-clients-${day}.csv`, content: Buffer.from(portfolioCsv(p), "utf8"), contentType: "text/csv; charset=utf-8" };
  const render = opts.renderPdf ?? ((html: string, banner: string) => renderHtmlPdf(html, { pageBanner: banner, fetchImage: async () => null }));
  return { filename: `internal-threat-watch-all-clients-${day}.pdf`, content: await render(portfolioReportHtml(p), INTERNAL_BANNER), contentType: "application/pdf" };
}

// ---- Schedules --------------------------------------------------------------------------------------

export type PortfolioScheduleRow = {
  id: string;
  owner: string;
  kind: "threat_portfolio";
  created_by: string | null;
  format: PortfolioFormat;
  frequency: ReportFrequency;
  recipients: string[];
  enabled: boolean;
  last_sent: string | null;
  next_due: string | null;
};
const COLUMNS = "id, owner, kind, created_by, format, frequency, recipients, enabled, last_sent, next_due";
export type PortfolioSchedule = { id: string; format: PortfolioFormat; frequency: ReportFrequency; recipients: string[]; enabled: boolean; lastSent: string | null; nextDue: string | null };
const toSchedule = (r: PortfolioScheduleRow): PortfolioSchedule => ({ id: r.id, format: r.format, frequency: r.frequency, recipients: r.recipients, enabled: r.enabled, lastSent: r.last_sent, nextDue: r.next_due });

const audit = (supabase: SupabaseClient, ownerId: string, op: string, id: string, metadata: Record<string, unknown> = {}) =>
  logAuditEvent(supabase, { actorId: ownerId, ownerId, action: "threat_portfolio.scheduled", resourceType: "scheduled_report", resourceId: id, metadata: { op, ...metadata } });

// The all-clients view is the caller's own (portfolio.ts reads it for them),
// so a schedule always belongs to, and is read as, the person setting it up.
export async function listPortfolioSchedules(supabase: SupabaseClient, ownerId: string): Promise<{ ok: true; schedules: PortfolioSchedule[] } | Failure> {
  const { data, error } = await supabase.from("scheduled_reports").select(COLUMNS).eq("owner", ownerId).eq("kind", "threat_portfolio").order("created_at", { ascending: true }).limit(PORTFOLIO_SCHEDULE_MAX * 2);
  if (error) return dbFailure(error);
  return { ok: true, schedules: ((data ?? []) as PortfolioScheduleRow[]).map(toSchedule) };
}

export async function createPortfolioSchedule(supabase: SupabaseClient, ownerId: string, input: z.output<typeof portfolioScheduleCreateSchema>): Promise<{ ok: true; schedule: PortfolioSchedule } | Failure> {
  const existing = await supabase.from("scheduled_reports").select("id").eq("owner", ownerId).eq("kind", "threat_portfolio");
  if (existing.error) return dbFailure(existing.error);
  if (((existing.data ?? []) as unknown[]).length >= PORTFOLIO_SCHEDULE_MAX) return { ok: false, status: 409, error: `You can have ${PORTFOLIO_SCHEDULE_MAX} scheduled all-clients reports.`, code: "too_many" };
  const people = await checkRecipients(supabase, ownerId, input.recipients);
  if (people) return people;
  const { data, error } = await supabase
    .from("scheduled_reports")
    .insert({ owner: ownerId, kind: "threat_portfolio", created_by: ownerId, threat_view_id: null, sections: null, format: input.format, frequency: input.frequency, recipients: input.recipients, enabled: true, target_url: null, next_due: null })
    .select(COLUMNS)
    .maybeSingle();
  if (error || !data) return dbFailure(error ?? { message: "insert returned nothing" });
  const row = data as PortfolioScheduleRow;
  await audit(supabase, ownerId, "created", row.id, { frequency: input.frequency, format: input.format, recipients: input.recipients.length });
  return { ok: true, schedule: toSchedule(row) };
}

export async function updatePortfolioSchedule(supabase: SupabaseClient, ownerId: string, id: string, input: z.output<typeof portfolioScheduleUpdateSchema>, now = new Date()): Promise<{ ok: true; schedule: PortfolioSchedule } | Failure> {
  if (input.recipients) {
    const people = await checkRecipients(supabase, ownerId, input.recipients);
    if (people) return people;
  }
  const patch: Record<string, unknown> = { updated_at: now.toISOString() };
  if (input.format) patch.format = input.format;
  if (input.frequency) {
    const due = await dueAtNewFrequency(supabase, { id, ownerId, kind: "threat_portfolio" }, input.frequency);
    if (!due.ok) return dbFailure(due.error);
    Object.assign(patch, due.patch);
  }
  if (input.recipients) patch.recipients = input.recipients;
  if (input.enabled !== undefined) patch.enabled = input.enabled;
  const { data, error } = await supabase.from("scheduled_reports").update(patch).eq("id", id).eq("owner", ownerId).eq("kind", "threat_portfolio").select(COLUMNS).maybeSingle();
  if (error) return dbFailure(error);
  if (!data) return { ok: false, status: 404, error: "Scheduled report not found" };
  await audit(supabase, ownerId, "updated", id, { fields: Object.keys(input) });
  return { ok: true, schedule: toSchedule(data as PortfolioScheduleRow) };
}

export async function deletePortfolioSchedule(supabase: SupabaseClient, ownerId: string, id: string): Promise<{ ok: true } | Failure> {
  const { data, error } = await supabase.from("scheduled_reports").delete().eq("id", id).eq("owner", ownerId).eq("kind", "threat_portfolio").select("id");
  if (error) return dbFailure(error);
  if (((data ?? []) as unknown[]).length === 0) return { ok: false, status: 404, error: "Scheduled report not found" };
  await audit(supabase, ownerId, "deleted", id);
  return { ok: true };
}

// ---- Sending ----------------------------------------------------------------------------------------

export type PortfolioReportOutcome =
  | { kind: "skipped"; reason: "threat_watch_off" | "not_entitled" | "no_recipients" }
  | { kind: "undelivered"; failed: Array<{ recipient: string; error: string }> }
  | { kind: "sent"; delivered: string[]; failed: Array<{ recipient: string; error: string }>; dropped: string[] };

export type PortfolioReportDeps = {
  siteUrl: string;
  send: SendReportEmail;
  /** Agency or above on the account (planGate with THREAT_PORTFOLIO_TIER in production). */
  planCheck: (ownerId: string) => Promise<PlanCheck>;
  renderPdf?: (html: string, banner: string) => Promise<Buffer>;
  now?: Date;
};

/** One due all-clients report. Skipped ones stay due; a read that fails throws and leaves it due. */
export async function runDuePortfolioReport(supabase: SupabaseClient, report: PortfolioScheduleRow, deps: PortfolioReportDeps): Promise<PortfolioReportOutcome> {
  const now = deps.now ?? new Date();
  if (!threatWatchEnabled()) return { kind: "skipped", reason: "threat_watch_off" };
  const plan = await deps.planCheck(report.owner);
  if (plan === "error") throw new Error("Could not check the owner's plan");
  if (plan === "denied") return { kind: "skipped", reason: "not_entitled" };
  const team = await loadAssignees(supabase, report.owner);
  if (!team.ok) throw new Error("Could not read the account's people");
  const allowed = new Set(team.assignees.flatMap((p) => (p.email ? [p.email.toLowerCase()] : [])));
  const to = report.recipients.filter((r) => allowed.has(r.toLowerCase()));
  const dropped = report.recipients.filter((r) => !allowed.has(r.toLowerCase()));
  if (to.length === 0) return { kind: "skipped", reason: "no_recipients" };

  // Who the account can see today, on each client's plan today.
  const portfolio = await loadPortfolio(supabase, report.owner, { now });
  const file = await renderPortfolioReport(portfolio, report.format, { renderPdf: deps.renderPdf });
  const html = [
    `<div style="font-family:system-ui,sans-serif;max-width:600px;margin:0 auto">`,
    `<p style="color:#b31a1a;font-weight:bold">${escapeHtml(INTERNAL_BANNER)}.</p>`,
    `<h2>Threat Watch across all your clients</h2>`,
    `<p>Your ${report.frequency} all-clients report is attached: ${portfolio.clients.length} accounts and ${portfolio.threats.length} threats.</p>`,
    `<p><a href="${deps.siteUrl}/dashboard/threats/portfolio">Open All clients</a></p>`,
    `<p style="color:#888;font-size:12px">You get this because you're on the account. Change or stop it on the All clients page.</p>`,
    `</div>`,
  ].join("\n");
  const delivery = await deliverReportEmail(to, { subject: "Internal: Threat Watch across all your clients", html, attachments: [{ filename: file.filename, content: file.content }] }, deps.send);
  if (delivery.delivered.length === 0) return { kind: "undelivered", failed: delivery.failed };
  await markReportSent(supabase, report.id, report.frequency, now, report.next_due);
  await logAuditEvent(supabase, {
    actorId: null,
    ownerId: report.owner,
    action: "threat_portfolio.sent",
    resourceType: "scheduled_report",
    resourceId: report.id,
    metadata: { format: report.format, delivered: delivery.delivered.length, failed: delivery.failed.length, dropped: dropped.length, accounts: portfolio.clients.length },
  });
  return { kind: "sent", delivered: delivery.delivered, failed: delivery.failed, dropped };
}
