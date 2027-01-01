// Pages an on-call service didn't accept when they happened (oncall_waiting,
// migration 210): sent again until it does or they expire, and the owner told,
// since an on-call team that isn't paged has no way to know.
//
// Run every 10 minutes or so by src/scripts/deliver-webhooks.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { recordNotice } from "./notices";
import { ONCALL_NAMES, noteAccepted, noteRefused, openConnection, sendToOncall, type OncallConnection, type OncallPage } from "./oncallPages";
import { readAllRows } from "./pagedRead";
import { sendPlainEmail } from "./plainEmail";

/** Pages one connection may take in a run, so a long list can't hold up the rest. */
export const MAX_A_RUN = 50;
const MAX_REFUSALS = 3;
/** Long enough for one more try to have been made first. */
const TELL_AFTER_MINUTES = 5;
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

type Connection = OncallConnection & { owner: string; last_error: string | null; failing_since: string | null; failing_told_at: string | null };
type Waiting = { id: string; dedup_key: string; action: "open" | "close"; page: OncallPage | null; attempts: number; version: string };
export type PagesSummary = { sent: number; failing: number; errors: string[] };

async function connectionsById(db: SupabaseClient, ids: string[]): Promise<Connection[]> {
  const found: Connection[] = [];
  for (let i = 0; i < ids.length; i += 100) {
    const { data, error } = await db.from("ticket_integrations").select("*").in("id", ids.slice(i, i + 100));
    if (error) throw new Error(`on-call connections: ${error.message}`);
    found.push(...((data ?? []) as Connection[]));
  }
  return found;
}

export async function sendWaitingPages(db: SupabaseClient, now: Date = new Date()): Promise<PagesSummary> {
  const out: PagesSummary = { sent: 0, failing: 0, errors: [] };
  const due = await readAllRows<{ id: string; integration_id: string }>(() => db.from("oncall_waiting").select("id, integration_id").gt("expires_at", now.toISOString()));
  if (!due.ok) {
    if (!isMissingSchemaError(due.error)) out.errors.push(`pages waiting: ${due.error.message}`);
    return out;
  }
  let connections: Connection[];
  try {
    connections = await connectionsById(db, [...new Set(due.rows.map((r) => r.integration_id))]);
  } catch (err) {
    out.errors.push((err as Error).message);
    return out;
  }
  for (const row of connections) {
    try {
      const c = openConnection(row);
      if (!c) throw new Error("its key couldn't be opened");
      await sendOne(db, c, now, out);
    } catch (err) {
      out.errors.push(`on-call connection ${row.id}: ${(err as Error).message}`);
    }
  }
  return out;
}

async function sendOne(db: SupabaseClient, c: Connection, now: Date, out: PagesSummary): Promise<void> {
  // Least tried first, so a page a service will never accept can't block the rest.
  const { data, error } = await db.from("oncall_waiting").select("id").eq("integration_id", c.id).gt("expires_at", now.toISOString()).order("attempts", { ascending: true }).order("created_at", { ascending: true }).limit(MAX_A_RUN);
  if (error) throw new Error(error.message);
  let refusals = 0;
  let reason = "";
  let sent = 0;
  for (const { id } of (data ?? []) as Array<{ id: string }>) {
    // Read again just before sending: a scan may have found it fixed meanwhile.
    const { data: fresh, error: unread } = await db.from("oncall_waiting").select("id, dedup_key, action, page, attempts, version").eq("id", id).maybeSingle();
    if (unread) throw new Error(unread.message);
    const row = fresh as Waiting | null;
    if (!row) continue;
    const result = await sendToOncall(c, { key: row.dedup_key, page: row.action === "open" ? row.page : null });
    if (result.ok) {
      sent++;
      out.sent++;
      const gone = await db.from("oncall_waiting").delete().eq("id", id).eq("version", row.version);
      if (gone.error) throw new Error(`a page that was sent is still waiting: ${gone.error.message}`);
      continue;
    }
    refusals++;
    reason = result.error;
    const tried = await db.from("oncall_waiting").update({ attempts: row.attempts + 1 }).eq("id", id).eq("version", row.version);
    if (tried.error) throw new Error(tried.error.message);
    if (refusals >= MAX_REFUSALS) break;
  }
  if (refusals > 0) {
    out.failing++;
    await noteRefused(db, c, reason, now);
  } else if (sent > 0) await noteAccepted(db, c.id);
}

/** One email and one notice for each time a connection fails. Run after the sends, so one that has recovered isn't mentioned. */
export async function tellAboutPaging(db: SupabaseClient, now: Date = new Date()): Promise<{ told: number; errors: string[] }> {
  const out = { told: 0, errors: [] as string[] };
  const since = new Date(now.getTime() - TELL_AFTER_MINUTES * 60_000).toISOString();
  const read = await readAllRows<Connection>(() => db.from("ticket_integrations").select("id, owner, provider, last_error, failing_since, failing_told_at").in("provider", ["pagerduty", "opsgenie"]).lte("failing_since", since));
  if (!read.ok) {
    if (!isMissingSchemaError(read.error)) out.errors.push(`on-call connections: ${read.error.message}`);
    return out;
  }
  for (const c of read.rows.filter((r) => !r.failing_told_at || Date.parse(r.failing_told_at) < Date.parse(r.failing_since!))) {
    try {
      // First, so an email is never sent twice for the same trouble.
      const { error } = await db.from("ticket_integrations").update({ failing_told_at: now.toISOString() }).eq("id", c.id);
      if (error) throw new Error(error.message);
      const name = ONCALL_NAMES[c.provider];
      await recordNotice(db, { owner: c.owner, kind: "on-call-failing", title: `${name} isn't accepting our pages`, path: "/dashboard/integrations" });
      const { data, error: unread } = await db.from("users").select("email").eq("id", c.owner).maybeSingle();
      const email = (data as { email: string | null } | null)?.email;
      if (unread || !email) throw new Error("the owner's address couldn't be read");
      const mail = pagingEmail(name, c.last_error);
      if (!(await sendPlainEmail(email, mail.subject, mail.text))) throw new Error("the email wasn't sent");
      out.told++;
    } catch (err) {
      out.errors.push(`telling the owner of on-call connection ${c.id}: ${(err as Error).message}`);
    }
  }
  return out;
}

export function pagingEmail(name: string, reason: string | null): { subject: string; text: string } {
  return {
    subject: `${name} isn't accepting our pages`,
    text: [
      `We tried to page your on-call team through ${name}, and it didn't accept the page. Your team may not know about an urgent problem.${reason ? ` The last problem was: ${reason.replace(/\s+/g, " ")}` : ""}`,
      `Please check your dashboard now for anything critical: ${SITE_URL}/dashboard`,
      `We keep trying every 10 minutes or so. A page about a scan finding waits for up to 7 days, and one about Threat Watch for a day. If the problem is fixed first, we don't page about it.`,
      `If the key has changed, open "On-call alerting" on your Integrations page and choose "Change key". "Send a test" there shows whether it works: ${SITE_URL}/dashboard/integrations`,
    ].join("\n\n"),
  };
}

/** Pages too old to send. */
export async function deleteExpiredPages(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const { count, error } = await db.from("oncall_waiting").delete({ count: "exact" }).lt("expires_at", now.toISOString());
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: count ?? 0, error: null };
}
