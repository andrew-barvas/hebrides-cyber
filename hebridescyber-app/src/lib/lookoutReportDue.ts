// Which Lookout customers are owed a report, and when (LO-05). /lookout promises
// one a quarter on Essentials and one a month on Assured. Counted from the end
// of the last published period, or from the start of the subscription. Shown in
// the admin Lookout tab, and emailed weekly by lookout-reports-due.yml.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "./email";
import { customerEmails } from "./lookoutCustomer";
import { chunk, readAllRows } from "./pagedRead";
import { PLAN_LABELS } from "./planAccess";

export const REPORT_EVERY_MONTHS = { lookout_essentials: 3, lookout_assured: 1 } as const;
export type LookoutPlan = keyof typeof REPORT_EVERY_MONTHS;
/** The email goes out weekly, so this must be over 7 or a report could fall due unmentioned. */
export const DUE_SOON_DAYS = 10;

export type DueReport = { customer: string; email: string | null; plan: LookoutPlan; dueOn: string; daysLeft: number; draftStarted: boolean; firstReport: boolean };

/** Same day, that many months on; the last day of the month when it's shorter. */
export function addMonths(date: string, months: number): string {
  const [y, m, d] = date.slice(0, 10).split("-").map(Number);
  const lastDay = new Date(Date.UTC(y, m - 1 + months + 1, 0)).getUTCDate();
  return new Date(Date.UTC(y, m - 1 + months, Math.min(d, lastDay))).toISOString().slice(0, 10);
}

/** Pure: when this customer's next report is due. */
export function nextReportDue(plan: LookoutPlan, startedOn: string, lastPublishedEnd: string | null, today: string): { dueOn: string; daysLeft: number } {
  const dueOn = addMonths(lastPublishedEnd ?? startedOn, REPORT_EVERY_MONTHS[plan]);
  return { dueOn, daysLeft: Math.round((Date.parse(dueOn) - Date.parse(today)) / 86_400_000) };
}

type Report = { id: string; customer: string; status: string; period_end: string };

/** Every active Lookout customer's next report, soonest first. Throws if a read fails: that isn't "nothing due". */
export async function loadDueReports(db: SupabaseClient, now: Date = new Date()): Promise<DueReport[]> {
  const subs = await readAllRows<{ id: string; owner: string; plan: LookoutPlan; created_at: string }>(() =>
    db.from("subscriptions").select("id, owner, plan, created_at").eq("status", "active").in("plan", Object.keys(REPORT_EVERY_MONTHS))
  );
  if (!subs.ok) throw new Error(subs.error.message);
  const reports: Report[] = [];
  const emails = new Map<string, string>();
  for (const owners of chunk(subs.rows.map((s) => s.owner))) {
    const read = await readAllRows<Report>(() => db.from("lookout_reports").select("id, customer, status, period_end").in("customer", owners));
    if (!read.ok) throw new Error(read.error.message);
    reports.push(...read.rows);
    for (const [id, email] of await customerEmails(db, owners)) emails.set(id, email);
  }
  const today = now.toISOString().slice(0, 10);
  return subs.rows
    .map((s) => {
      const theirs = reports.filter((r) => r.customer === s.owner);
      const last = theirs.filter((r) => r.status !== "draft").map((r) => r.period_end).sort().at(-1) ?? null;
      return {
        customer: s.owner,
        email: emails.get(s.owner) ?? null,
        plan: s.plan,
        ...nextReportDue(s.plan, s.created_at, last, today),
        draftStarted: theirs.some((r) => r.status === "draft" && (!last || r.period_end > last)),
        firstReport: last === null,
      };
    })
    .sort((a, b) => a.daysLeft - b.daysLeft);
}

const days = (n: number) => `${n} day${n === 1 ? "" : "s"}`;
/** "3 days late", "due today", "due in 12 days". */
export const dueWording = (daysLeft: number) => (daysLeft < 0 ? `${days(-daysLeft)} late` : daysLeft === 0 ? "due today" : `due in ${days(daysLeft)}`);

/** Pure: the weekly email, or null when nothing is late or due soon. */
export function dueReportsEmail(all: DueReport[], adminUrl: string): { subject: string; html: string } | null {
  const due = all.filter((r) => r.daysLeft <= DUE_SOON_DAYS);
  if (due.length === 0) return null;
  const late = due.filter((r) => r.daysLeft < 0).length;
  const reports = `${due.length} Lookout report${due.length === 1 ? "" : "s"}`;
  return {
    subject: late ? `${reports} to write, ${late} late` : `${reports} to write`,
    html: [
      "<ul>",
      ...due.map((r) => `<li>${escapeHtml(r.email ?? r.customer)} (${escapeHtml(PLAN_LABELS[r.plan])}): ${dueWording(r.daysLeft)}, ${r.dueOn}. ${r.draftStarted ? "A draft is started." : "No draft yet."}</li>`),
      "</ul>",
      `<p><a href="${escapeHtml(adminUrl)}">Open the admin panel</a>, then Lookout reports.</p>`,
    ].join(""),
  };
}
