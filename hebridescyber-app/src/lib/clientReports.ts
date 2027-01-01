// A client's own report (renderPortfolioReportHtml over that client's sites),
// emailed each week or month to the people the agency lists: a
// scheduled_reports row with kind 'client' (migration 170), one a client.
//
// These go to people outside the account with nobody looking first, so
// anything that couldn't be read stops the send, including what the download
// lets pass (triage and branding): it stays due and the next run tries again.
//
// The PDF has no tags for a screen reader, so the email is the same page as
// text. It has no link to the dashboard, which a client can't open.
import type { ClientSignals } from "./clientSignals";
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadClients, sitesOfClient, type ClientFailure, type ClientsAnswer, type ClientSummary } from "./clients";
import { isMissingSchemaError } from "./dbErrors";
import { escapeHtml } from "./email";
import { renderHtmlPdf } from "./htmlPdf";
import { readAllRows, type ReadError } from "./pagedRead";
import { loadPortfolioInput } from "./portfolioData";
import { renderPortfolioReportHtml } from "./portfolioReport";
import type { ClientSoftware } from "./softwareListClients";
import { deliverReportEmail, dueAtNewFrequency, markReportSent, type PlanCheck, type ReportDelivery, type ScheduledReport, type SendReportEmail } from "./scheduledReports";

export const MAX_CLIENT_RECIPIENTS = 5;

export type ClientReportSettings = { frequency: "weekly" | "monthly"; recipients: string[] };
export type ClientReport = ClientReportSettings & { lastSent: string | null; nextDue: string | null };
/** What the Clients page is given: each client with its schedule, if it has one. */
export type ClientsPage = Omit<ClientsAnswer, "clients"> & { clients: (ClientSummary & { report: ClientReport | null; software: ClientSoftware | null; /** What is urgent today beside its findings; left out for a client with no sites. */ signals?: ClientSignals })[]; /** Signals that couldn't be read, in words. */ signalsUnread?: string[]; /** False: the parts lists couldn't be read, so a null `software` says nothing. */ softwareKnown: boolean };

const failure = (e: ReadError): ClientFailure => {
  if (isMissingSchemaError(e)) return { ok: false, status: 503, error: "Scheduled client reports aren't available on this server yet." };
  if (e.code === "23505") return { ok: false, status: 409, error: "This client's report was changed just now. Reload the page and try again." };
  return { ok: false, status: 500, error: e.message };
};

/** Every schedule the account has, by client. None, before migration 170 has run. */
export async function clientReportsOf(db: SupabaseClient, ownerId: string): Promise<{ ok: true; reports: Map<string, ClientReport> } | ClientFailure> {
  const read = await readAllRows<{ id: string; client_id: string; frequency: ClientReport["frequency"]; recipients: string[]; last_sent: string | null; next_due: string | null }>(() =>
    db.from("scheduled_reports").select("id, client_id, frequency, recipients, last_sent, next_due").eq("owner", ownerId).eq("kind", "client"),
  );
  if (!read.ok) return isMissingSchemaError(read.error) ? { ok: true, reports: new Map() } : failure(read.error);
  return { ok: true, reports: new Map(read.rows.map((r) => [r.client_id, { frequency: r.frequency, recipients: r.recipients, lastSent: r.last_sent, nextDue: r.next_due }])) };
}

export async function saveClientReport(db: SupabaseClient, ownerId: string, clientId: string, settings: ClientReportSettings, now: Date = new Date()): Promise<{ ok: true } | ClientFailure> {
  const client = await db.from("clients").select("id, archived_at").eq("owner", ownerId).eq("id", clientId).maybeSingle();
  if (client.error) return failure(client.error);
  if (!client.data) return { ok: false, status: 404, error: "Client not found" };
  if ((client.data as { archived_at: string | null }).archived_at) return { ok: false, status: 409, error: "This client is archived. Bring them back first." };

  const recipients = [...new Set(settings.recipients.map((r) => r.trim().toLowerCase()))];
  const existing = await db.from("scheduled_reports").select("id").eq("owner", ownerId).eq("kind", "client").eq("client_id", clientId).maybeSingle();
  if (existing.error) return failure(existing.error);
  if (!existing.data) {
    const { error } = await db.from("scheduled_reports").insert({ owner: ownerId, kind: "client", client_id: clientId, target_url: null, frequency: settings.frequency, format: "pdf", recipients, enabled: true, last_sent: null, next_due: now.toISOString() });
    return error ? failure(error) : { ok: true };
  }
  const { id } = existing.data as { id: string };
  const due = await dueAtNewFrequency(db, { id, ownerId, kind: "client" }, settings.frequency);
  if (!due.ok) return failure(due.error);
  const { error } = await db.from("scheduled_reports").update({ ...due.patch, recipients, updated_at: now.toISOString() }).eq("owner", ownerId).eq("id", id);
  return error ? failure(error) : { ok: true };
}

export async function stopClientReport(db: SupabaseClient, ownerId: string, clientId: string): Promise<{ ok: true } | ClientFailure> {
  const { data, error } = await db.from("scheduled_reports").delete().eq("owner", ownerId).eq("kind", "client").eq("client_id", clientId).select("id");
  if (error) return failure(error);
  return (data ?? []).length > 0 ? { ok: true } : { ok: false, status: 404, error: "This client has no scheduled report." };
}

export type ClientReportDeps = {
  send: SendReportEmail;
  /** Is the owner on the Agency plan? */
  planCheck: (ownerId: string) => Promise<PlanCheck>;
  now?: Date;
};
export type ClientReportOutcome =
  /** Nothing was sent, and it stays due. */
  | { kind: "skipped"; reason: "not_entitled" | "archived" | "no_sites" | "not_scanned" }
  | { kind: "undelivered"; failed: ReportDelivery["failed"] }
  | ({ kind: "sent" } & ReportDelivery);

/** One due client report, start to finish. Throws, leaving it due, when anything it says couldn't be read. */
export async function runDueClientReport(db: SupabaseClient, report: ScheduledReport, deps: ClientReportDeps): Promise<ClientReportOutcome> {
  const now = deps.now ?? new Date();
  const plan = await deps.planCheck(report.owner);
  if (plan === "error") throw new Error("Could not check the owner's plan");
  if (plan === "denied") return { kind: "skipped", reason: "not_entitled" };

  const known = await loadClients(db, report.owner);
  if (!known.ok) throw new Error(`Could not read the clients: ${known.error}`);
  const client = known.clients.find((c) => c.id === report.client_id);
  if (!client) throw new Error("Its client could not be found");
  if (client.archived_at) return { kind: "skipped", reason: "archived" };

  const input = { ...sitesOfClient(await loadPortfolioInput(db, report.owner, now, { strict: true }), known.clientOf, client.id), clientName: client.name, clientLogoUrl: client.logo_url ?? undefined };
  if (input.sites.length === 0) return { kind: "skipped", reason: "no_sites" };
  if (!input.sites.some((s) => s.scan)) return { kind: "skipped", reason: "not_scanned" };

  const page = renderPortfolioReportHtml(input);
  const from = input.branding?.name?.trim() || (input.branding ? "The company that looks after your website" : "Someone with a Hebrides Cyber account");
  const why = `<p>The same report is attached as a PDF. ${escapeHtml(from)} set this up to reach you each ${report.frequency === "weekly" ? "week" : "month"}. To stop it, ask them.</p>`;
  const email = {
    subject: `Security report: ${client.name}`,
    html: page.replace("</body>", () => `${why}</body>`),
    attachments: [{ filename: `security-report-${now.toISOString().slice(0, 10)}.pdf`, content: await renderHtmlPdf(page) }],
  };
  // An account can write its own row, so the limit is kept here as well as in the form.
  const delivery = await deliverReportEmail(report.recipients.slice(0, MAX_CLIENT_RECIPIENTS), email, deps.send);
  if (delivery.delivered.length === 0) return { kind: "undelivered", failed: delivery.failed };
  await markReportSent(db, report.id, report.frequency, now, report.next_due);
  return { kind: "sent", ...delivery };
}
