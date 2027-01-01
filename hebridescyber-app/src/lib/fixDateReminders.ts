// Dates agreed after a penetration test, told once each (engagement_reminders,
// migration 203). Run daily by send-due-reminders.ts.
//
//   - an agreed fix date is a week away, and then that it has passed
//   - a risk they accepted is due for another look
//
// The email says how many and when, never which system or weakness. Errors name
// no customer: the job's log is public.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { loadFixDates, type FindingFixDate } from "./engagementFixDates";
import { notifyOwner } from "./engagementNotify";
import { loadRisks, type FindingRisk } from "./engagementRisks";
import type { EngagementState } from "./exploitability/types";
import { recordNotice } from "./notices";
import { readAllRows } from "./pagedRead";
import { forPublicLog } from "./publicLog";

const WEEK = 7;
const DAY_MS = 86_400_000;

export type ReminderFacts = {
  fixDates: Array<Pick<FindingFixDate, "id" | "fixed"> & { agreed: { dueOn: string; late: boolean } | null }>;
  risks: Array<Pick<FindingRisk, "id" | "fixed"> & { accepted: { reviewOn: string } | null }>;
};
export type DueReminder = { /** What it is about and for which day: sent once. */ key: string; what: string; line: string };

const words = (day: string) => new Date(day).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const findings = (n: number) => `${n} finding${n === 1 ? "" : "s"}`;
/** How many fall on each day, soonest first. */
const byDay = (days: string[]) => [...new Set(days)].sort().map((day) => ({ day, n: days.filter((d) => d === day).length }));

/** Pure. Days are UTC days, as the pages show them. */
export function dueReminders(f: ReminderFacts, now: Date): DueReminder[] {
  const day = (offset: number) => new Date(now.getTime() + offset * DAY_MS).toISOString().slice(0, 10);
  const out: DueReminder[] = [];
  const accepted = new Set(f.risks.filter((r) => r.accepted).map((r) => r.id));
  const agreed = f.fixDates.flatMap((d) => (d.agreed && !d.fixed && !accepted.has(d.id) ? [d.agreed] : []));
  for (const { day: due, n } of byDay(agreed.filter((a) => a.dueOn >= day(0) && a.dueOn <= day(WEEK)).map((a) => a.dueOn))) {
    out.push({ key: `fix:${due}`, what: `fixes agreed for ${words(due)}`, line: `You agreed to fix ${findings(n)} by ${words(due)}. If that has to move, suggest another date on your engagement page.` });
  }
  for (const { day: due, n } of byDay(agreed.filter((a) => a.late && a.dueOn >= day(-WEEK)).map((a) => a.dueOn))) {
    out.push({ key: `late:${due}`, what: `an agreed fix date has passed`, line: `${findings(n)} you agreed to fix by ${words(due)} ${n === 1 ? "hasn't" : "haven't"} been shown to be fixed. Ask for a retest if the work is done, or suggest another date.` });
  }
  for (const { day: due, n } of byDay(f.risks.flatMap((r) => (r.accepted && !r.fixed && r.accepted.reviewOn <= day(WEEK) ? [r.accepted.reviewOn] : [])))) {
    out.push({ key: `risk:${due}`, what: `accepted risk${n === 1 ? "" : "s"} to review by ${words(due)}`, line: `${findings(n)} you decided not to fix for now ${n === 1 ? "is" : "are"} due for another look by ${words(due)}. After that ${n === 1 ? "it goes" : "they go"} back on your work list.` });
  }
  return out;
}

type Engagement = { id: string; owner: string; reference: string; state: EngagementState };
export type ReminderResult = { tests: number; sent: number; errors: string[] };

export async function sendFixDateReminders(db: SupabaseClient, now: Date = new Date()): Promise<ReminderResult> {
  const out: ReminderResult = { tests: 0, sent: 0, errors: [] };
  const read = await readAllRows<Engagement>(() => db.from("engagements").select("id, owner, reference, state").in("state", ["authorised", "in_window", "reported", "closed"]));
  if (!read.ok) throw new Error(`Could not read the engagements: ${read.error.message}`);
  for (const e of read.rows) {
    out.tests++;
    try {
      if (await remind(db, e, now)) out.sent++;
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;
}

async function remind(db: SupabaseClient, e: Engagement, now: Date): Promise<boolean> {
  const [fixDates, risks] = await Promise.all([loadFixDates(db, e, now), loadRisks(db, e)]);
  if (!fixDates.ok) throw new Error(fixDates.error.message);
  if (!risks.ok) throw new Error(risks.error.message);
  const due = dueReminders({ fixDates: fixDates.data, risks: risks.data }, now);

  // Claimed before sending, so two runs can't both send it; given back if it doesn't go.
  const claimed: DueReminder[] = [];
  let sent = false;
  try {
    for (const d of due) {
      const { error } = await db.from("engagement_reminders").insert({ engagement_id: e.id, owner: e.owner, about: d.key });
      if (!error) claimed.push(d);
      else if (isMissingSchemaError(error)) return false; // before migration 203
      else if (error.code !== "23505") throw new Error(error.message);
    }
    if (claimed.length === 0) return false;
    const title = `Engagement ${e.reference}: ${claimed.length === 1 ? claimed[0].what : `${claimed.length} dates coming up`}`;
    const path = `/dashboard/engagements/${e.id}` as const;
    sent = await notifyOwner(db, e.owner, title, claimed.map((d) => d.line).join(" "), path);
    if (!sent) throw new Error("a penetration test reminder wasn't sent");
    await recordNotice(db, { owner: e.owner, kind: "engagement", title, path });
    return true;
  } finally {
    if (!sent && claimed.length > 0) {
      const undo = await db.from("engagement_reminders").delete().eq("engagement_id", e.id).in("about", claimed.map((d) => d.key));
      if (undo.error) console.error("[fix-date-reminders] a reminder that wasn't sent is marked as sent:", forPublicLog(undo.error.message));
    }
  }
}
