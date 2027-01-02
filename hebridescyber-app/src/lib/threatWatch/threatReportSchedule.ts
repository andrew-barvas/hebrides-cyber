// Scheduled Threat Watch reports (docs/THREAT-WATCH.md §3.8, E-80 phase 7b):
// rows of scheduled_reports with kind 'threat_watch', a saved view
// (threat_view_id), the sections, and who set it up (created_by, 103). The
// existing scheduled-reports job sends them (send-scheduled-reports.ts): it
// runs on GitHub's schedule, so a report goes out on the first run after it
// falls due, not at an exact time.
//
// At every send, nothing is taken on trust from when it was set up:
//   - the account must still be on Pro and Threat Watch on;
//   - the view must still exist and be the setter's or shared, and the setter
//     still on the account. A deleted view never widens to "everything": the
//     report waits until someone chooses another;
//   - recipients must still be the account owner or on its team. Anyone else
//     on the list is dropped (the user chose this: a list of unfixed
//     exposures stays within the account).
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import type { EmailAttachment } from "../email";
import { loadAssignees } from "../findingAssignments";
import { renderHtmlPdf } from "../htmlPdf";
import { dueAtNewFrequency, markReportSent, type PlanCheck, type ReportFrequency, type SendReportEmail, deliverReportEmail } from "../scheduledReports";
import { accountRole } from "../teamAccess";
import { threatWatchEnabled } from "./config";
import { gatherThreatReport, headline, REPORT_FORMATS, SECTION_LABELS, sectionsSchema, threatReportCsv, threatReportHtml, threatReportJson, type ReportFormat, type ReportSection, type ThreatReportData } from "./reportBuilder";

export const THREAT_SCHEDULE_MAX = 10;
export const RECIPIENTS_MAX = 10;
const FREQUENCIES = ["daily", "weekly", "monthly"] as const;

const recipients = z
  .array(z.string().trim().toLowerCase().email().max(254))
  .min(1, "add at least one recipient")
  .max(RECIPIENTS_MAX, `at most ${RECIPIENTS_MAX} recipients`)
  .transform((v) => [...new Set(v)]);
export const scheduleCreateSchema = z
  .object({
    view_id: z.string().uuid(),
    sections: sectionsSchema,
    format: z.enum(REPORT_FORMATS),
    frequency: z.enum(FREQUENCIES),
    recipients,
  })
  .strict();
export const scheduleUpdateSchema = z
  .object({
    view_id: z.string().uuid().optional(),
    sections: sectionsSchema.optional(),
    format: z.enum(REPORT_FORMATS).optional(),
    frequency: z.enum(FREQUENCIES).optional(),
    recipients: recipients.optional(),
    enabled: z.boolean().optional(),
  })
  .strict()
  .refine((v) => Object.keys(v).length > 0, "nothing to change");

export type ThreatScheduleRow = {
  id: string;
  owner: string;
  kind: "threat_watch";
  created_by: string | null;
  threat_view_id: string | null;
  sections: unknown;
  format: ReportFormat;
  frequency: ReportFrequency;
  recipients: string[];
  enabled: boolean;
  last_sent: string | null;
  next_due: string | null;
};
export const SCHEDULE_COLUMNS = "id, owner, kind, created_by, threat_view_id, sections, format, frequency, recipients, enabled, last_sent, next_due";

export type ThreatSchedule = {
  id: string;
  viewId: string | null;
  /** The view was deleted: it waits until someone chooses another. */
  needsView: boolean;
  sections: ReportSection[];
  format: ReportFormat;
  frequency: ReportFrequency;
  recipients: string[];
  enabled: boolean;
  lastSent: string | null;
  nextDue: string | null;
  mine: boolean;
};

export type Failure = { ok: false; status: 400 | 403 | 404 | 409 | 500 | 503; error: string; code?: string };
export const dbFailure = (error: { message: string; code?: string }): Failure =>
  isMissingSchemaError(error) ? { ok: false, status: 503, error: "Scheduled Threat Watch reports aren't available on this server yet." } : { ok: false, status: 500, error: error.message };

/** Stored sections, read back through the schema: anything unknown is dropped, and none at all is the default. */
export function storedSections(raw: unknown): ReportSection[] {
  const r = sectionsSchema.safeParse(Array.isArray(raw) ? raw.filter((s) => typeof s === "string" && s in SECTION_LABELS) : []);
  return r.success ? r.data : ["headline"];
}

const toSchedule = (r: ThreatScheduleRow, callerId: string): ThreatSchedule => ({
  id: r.id,
  viewId: r.threat_view_id,
  needsView: r.threat_view_id === null,
  sections: storedSections(r.sections),
  format: r.format,
  frequency: r.frequency,
  recipients: r.recipients,
  enabled: r.enabled,
  lastSent: r.last_sent,
  nextDue: r.next_due,
  mine: r.created_by === callerId,
});

/** The email addresses a Threat Watch report may go to: the account owner's and its team's. */
export async function accountEmails(supabase: SupabaseClient, ownerId: string): Promise<Set<string> | null> {
  const team = await loadAssignees(supabase, ownerId);
  if (!team.ok) return null;
  return new Set(team.assignees.flatMap((p) => (p.email ? [p.email.toLowerCase()] : [])));
}

export async function checkRecipients(supabase: SupabaseClient, ownerId: string, list: string[]): Promise<Failure | null> {
  const allowed = await accountEmails(supabase, ownerId);
  if (!allowed) return { ok: false, status: 500, error: "could not read the team" };
  const outside = list.filter((r) => !allowed.has(r));
  return outside.length > 0 ? { ok: false, status: 400, error: `Threat Watch reports go only to people on this account. Not on it: ${outside.join(", ")}.`, code: "recipient_not_on_account" } : null;
}

/** The view must be one the setter may use: theirs or shared, on this account, for exposures. */
async function checkView(supabase: SupabaseClient, ownerId: string, callerId: string, viewId: string): Promise<Failure | null> {
  const { data, error } = await supabase.from("saved_views").select("id, created_by, shared").eq("id", viewId).eq("owner", ownerId).eq("scope", "threat_exposures").maybeSingle();
  if (error) return dbFailure(error);
  const v = data as { id: string; created_by: string | null; shared: boolean } | null;
  return v && (v.shared || v.created_by === callerId) ? null : { ok: false, status: 404, error: "View not found", code: "view_missing" };
}

export async function listThreatSchedules(supabase: SupabaseClient, ownerId: string, callerId: string): Promise<{ ok: true; schedules: ThreatSchedule[] } | Failure> {
  const { data, error } = await supabase.from("scheduled_reports").select(SCHEDULE_COLUMNS).eq("owner", ownerId).eq("kind", "threat_watch").order("created_at", { ascending: true }).limit(THREAT_SCHEDULE_MAX * 2);
  if (error) return dbFailure(error);
  return { ok: true, schedules: ((data ?? []) as ThreatScheduleRow[]).map((r) => toSchedule(r, callerId)) };
}

const audit = (supabase: SupabaseClient, ownerId: string, actorId: string | null, op: string, id: string, metadata: Record<string, unknown> = {}) =>
  logAuditEvent(supabase, { actorId, ownerId, action: "threat_report.scheduled", resourceType: "scheduled_report", resourceId: id, metadata: { op, ...metadata } });

export async function createThreatSchedule(supabase: SupabaseClient, args: { ownerId: string; callerId: string; input: z.output<typeof scheduleCreateSchema> }): Promise<{ ok: true; schedule: ThreatSchedule } | Failure> {
  const { ownerId, callerId, input } = args;
  const existing = await supabase.from("scheduled_reports").select("id").eq("owner", ownerId).eq("kind", "threat_watch");
  if (existing.error) return dbFailure(existing.error);
  if (((existing.data ?? []) as unknown[]).length >= THREAT_SCHEDULE_MAX) return { ok: false, status: 409, error: `An account can have ${THREAT_SCHEDULE_MAX} scheduled Threat Watch reports.`, code: "too_many" };
  const view = await checkView(supabase, ownerId, callerId, input.view_id);
  if (view) return view;
  const people = await checkRecipients(supabase, ownerId, input.recipients);
  if (people) return people;
  const { data, error } = await supabase
    .from("scheduled_reports")
    .insert({ owner: ownerId, kind: "threat_watch", created_by: callerId, threat_view_id: input.view_id, sections: input.sections, format: input.format, frequency: input.frequency, recipients: input.recipients, enabled: true, target_url: null, next_due: null })
    .select(SCHEDULE_COLUMNS)
    .maybeSingle();
  if (error || !data) return dbFailure(error ?? { message: "insert returned nothing" });
  const row = data as ThreatScheduleRow;
  await audit(supabase, ownerId, callerId, "created", row.id, { view_id: input.view_id, frequency: input.frequency, format: input.format, recipients: input.recipients.length });
  return { ok: true, schedule: toSchedule(row, callerId) };
}

export async function updateThreatSchedule(
  supabase: SupabaseClient,
  args: { ownerId: string; callerId: string; id: string; input: z.output<typeof scheduleUpdateSchema>; now?: Date }
): Promise<{ ok: true; schedule: ThreatSchedule } | Failure> {
  const { ownerId, callerId, input } = args;
  if (input.view_id) {
    const view = await checkView(supabase, ownerId, callerId, input.view_id);
    if (view) return view;
  }
  if (input.recipients) {
    const people = await checkRecipients(supabase, ownerId, input.recipients);
    if (people) return people;
  }
  const patch: Record<string, unknown> = { updated_at: (args.now ?? new Date()).toISOString() };
  if (input.view_id) {
    patch.threat_view_id = input.view_id;
    // The view is read as whoever chose it.
    patch.created_by = callerId;
  }
  if (input.sections) patch.sections = input.sections;
  if (input.format) patch.format = input.format;
  if (input.frequency) {
    const due = await dueAtNewFrequency(supabase, { id: args.id, ownerId, kind: "threat_watch" }, input.frequency);
    if (!due.ok) return dbFailure(due.error);
    Object.assign(patch, due.patch);
  }
  if (input.recipients) patch.recipients = input.recipients;
  if (input.enabled !== undefined) patch.enabled = input.enabled;
  const { data, error } = await supabase.from("scheduled_reports").update(patch).eq("id", args.id).eq("owner", ownerId).eq("kind", "threat_watch").select(SCHEDULE_COLUMNS).maybeSingle();
  if (error) return dbFailure(error);
  if (!data) return { ok: false, status: 404, error: "Scheduled report not found" };
  await audit(supabase, ownerId, callerId, "updated", args.id, { fields: Object.keys(input) });
  return { ok: true, schedule: toSchedule(data as ThreatScheduleRow, callerId) };
}

export async function deleteThreatSchedule(supabase: SupabaseClient, args: { ownerId: string; callerId: string; id: string }): Promise<{ ok: true } | Failure> {
  const { data, error } = await supabase.from("scheduled_reports").delete().eq("id", args.id).eq("owner", args.ownerId).eq("kind", "threat_watch").select("id");
  if (error) return dbFailure(error);
  if (((data ?? []) as unknown[]).length === 0) return { ok: false, status: 404, error: "Scheduled report not found" };
  await audit(supabase, args.ownerId, args.callerId, "deleted", args.id);
  return { ok: true };
}

// ---- Sending ------------------------------------------------------------------------------------

/** The report as a file, in its format. The PDF draws without a browser. */
export async function renderThreatReportFile(data: ThreatReportData, format: ReportFormat, opts: { accountLabel: string; renderPdf?: (html: string) => Promise<Buffer> }): Promise<EmailAttachment & { contentType: string }> {
  const stamp = data.generatedAt.slice(0, 10);
  if (format === "pdf") {
    const pdf = await (opts.renderPdf ?? ((html: string) => renderHtmlPdf(html)))(threatReportHtml(data, { accountLabel: opts.accountLabel }));
    return { filename: `threat-watch-report-${stamp}.pdf`, content: pdf, contentType: "application/pdf" };
  }
  if (format === "csv") return { filename: `threat-watch-report-${stamp}.csv`, content: Buffer.from(threatReportCsv(data), "utf8"), contentType: "text/csv; charset=utf-8" };
  return { filename: `threat-watch-report-${stamp}.json`, content: Buffer.from(JSON.stringify(threatReportJson(data), null, 2), "utf8"), contentType: "application/json" };
}

function emailHtml(data: ThreatReportData, siteUrl: string, frequency: ReportFrequency, ownerId: string): string {
  const h = headline(data);
  const esc = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  return [
    `<div style="font-family:system-ui,sans-serif;max-width:600px;margin:0 auto">`,
    `<h2>Threat Watch report${data.view ? `: ${esc(data.view.name)}` : ""}</h2>`,
    `<p>Your ${frequency} report is attached.</p>`,
    `<ul>`,
    `<li>${h.openExposed} open and exposed</li>`,
    `<li>${h.overdue} past their deadline</li>`,
    `<li>${h.acceptedRisk} with the risk accepted (not fixed)</li>`,
    `<li>${h.couldntCheck} we couldn't check</li>`,
    `</ul>`,
    data.truncated ? `<p>The report covers the first ${data.rows.length} matching rows. Narrow the view to cover the rest.</p>` : "",
    `<p><a href="${siteUrl}/dashboard/threats/exposures?account=${encodeURIComponent(ownerId)}">Open Threat Watch</a></p>`,
    `<p style="color:#888;font-size:12px">You get this because you're on the account. Change or stop it under Threat Watch, Reports.</p>`,
    `</div>`,
  ].join("\n");
}

export type ThreatReportOutcome =
  | { kind: "skipped"; reason: "threat_watch_off" | "not_entitled" | "needs_view" | "setter_gone" | "no_recipients" }
  | { kind: "undelivered"; failed: Array<{ recipient: string; error: string }> }
  | { kind: "sent"; delivered: string[]; failed: Array<{ recipient: string; error: string }>; dropped: string[] };

export type ThreatReportDeps = {
  siteUrl: string;
  send: SendReportEmail;
  /** Pro or above on the account (planGate with THREAT_EXPOSURES_TIER in production). */
  planCheck: (ownerId: string) => Promise<PlanCheck>;
  renderPdf?: (html: string) => Promise<Buffer>;
  now?: Date;
};

/**
 * One due Threat Watch report, start to finish. Skipped ones stay due, so
 * they go out once the cause is fixed. Throws when something can't be read,
 * leaving it due; the job counts that as an error and the next run retries.
 */
export async function runDueThreatReport(supabase: SupabaseClient, report: ThreatScheduleRow, deps: ThreatReportDeps): Promise<ThreatReportOutcome> {
  const now = deps.now ?? new Date();
  if (!threatWatchEnabled()) return { kind: "skipped", reason: "threat_watch_off" };
  const plan = await deps.planCheck(report.owner);
  if (plan === "error") throw new Error("Could not check the owner's plan");
  if (plan === "denied") return { kind: "skipped", reason: "not_entitled" };
  if (!report.threat_view_id) return { kind: "skipped", reason: "needs_view" };

  // Read as whoever set it up, while they're still on the account; with them
  // gone, only a shared view (read as the owner) still makes sense.
  let viewerId = report.owner;
  let role = "owner";
  if (report.created_by && report.created_by !== report.owner) {
    const r = await accountRole(supabase, report.created_by, report.owner);
    if (r) {
      viewerId = report.created_by;
      role = r;
    }
  }
  const team = await loadAssignees(supabase, report.owner);
  if (!team.ok) throw new Error("Could not read the account's people");
  const allowed = new Set(team.assignees.flatMap((p) => (p.email ? [p.email.toLowerCase()] : [])));
  const accountLabel = team.assignees.find((p) => p.id === report.owner)?.email ?? "Your account";
  const to = report.recipients.filter((r) => allowed.has(r.toLowerCase()));
  const dropped = report.recipients.filter((r) => !allowed.has(r.toLowerCase()));
  if (to.length === 0) return { kind: "skipped", reason: "no_recipients" };

  const gathered = await gatherThreatReport(supabase, { ownerId: report.owner, viewerId, role, viewId: report.threat_view_id, sections: storedSections(report.sections), now });
  if (!gathered.ok) {
    // A personal view whose maker has left (or whose login was deleted) can't be read for them any more.
    if (gathered.code === "view_missing") return { kind: "skipped", reason: report.created_by !== viewerId ? "setter_gone" : "needs_view" };
    throw new Error(`Could not gather the report: ${gathered.error}`);
  }
  const file = await renderThreatReportFile(gathered.data, report.format, { accountLabel, renderPdf: deps.renderPdf });
  const subject = `Threat Watch report${gathered.data.view ? `: ${gathered.data.view.name}` : ""}`;
  const delivery = await deliverReportEmail(to, { subject, html: emailHtml(gathered.data, deps.siteUrl, report.frequency, report.owner), attachments: [{ filename: file.filename, content: file.content }] }, deps.send);
  if (delivery.delivered.length === 0) return { kind: "undelivered", failed: delivery.failed };
  await markReportSent(supabase, report.id, report.frequency, now, report.next_due);
  await logAuditEvent(supabase, {
    actorId: null,
    ownerId: report.owner,
    action: "threat_report.sent",
    resourceType: "scheduled_report",
    resourceId: report.id,
    metadata: { view_id: report.threat_view_id, format: report.format, delivered: delivery.delivered.length, failed: delivery.failed.length, dropped: dropped.length, rows: gathered.data.rows.length, truncated: gathered.data.truncated },
  });
  return { kind: "sent", delivered: delivery.delivered, failed: delivery.failed, dropped };
}
