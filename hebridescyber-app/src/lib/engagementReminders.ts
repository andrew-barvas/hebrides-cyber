// Reminders about a test, sent once each by the daily job (send-due-reminders.ts,
// migration 208): the customer can sign for their systems now, testing starts or
// its window closes soon, and a retest is planned, running out of time or can be
// asked for. Each goes to the customer, and to us and the testers where they have
// something to do.
//
// A reminder gives no permission and changes nothing. It names no system and no
// finding, only how many, like every other message about a test. Errors name no
// customer: the job's log is public.
import type { SupabaseClient } from "@supabase/supabase-js";
import { remindCustomer, type ReminderEvent } from "./engagementAlerts";
import { notifyTeam, notifyTesters } from "./engagementNotify";
import { isPaused } from "./engagementPauseRules";
import { loadReadiness } from "./engagementReadiness";
import { canRetestItem, retestTerms } from "./engagementRetestRules";
import { authorisationEndsBeforeWindow, canAuthorise, formatWhen } from "./engagementStatus";
import { ENGAGEMENT_COLUMNS, loadIncludedHostFacts, loadScope, type EngagementRow } from "./engagements";
import { UNFINISHED } from "./fixState";
import { readAllRows } from "./pagedRead";
import { currentTestState, loadTestFindings, type TestFinding } from "./workList";

const DAY_MS = 86_400_000;
export const SIGN_DAYS = 14;
export const START_DAYS = 3;
export const WINDOW_END_DAYS = 2;
export const RETEST_PLANNED_DAYS = 2;
export const RETEST_ENDING_DAYS = 5;
/** How long before retests can't be asked for. Shorter once all is marked fixed: they were told when it was. */
export const RETEST_ASK_DAYS = 14;
export const RETEST_ASK_READY_DAYS = 3;

/** `subject` is what it is about, usually a date: one that moves is told again. */
export type Reminder = { event: ReminderEvent; subject: string; detail: string; /** What to tell us as well. */ team?: string; /** What to tell the testers as well. */ testers?: string };

const when = (iso: string) => `${formatWhen(iso, "en-GB", "Europe/London")} (UK time)`;
const day = (iso: string) => new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" }).format(new Date(iso));
const stamp = (iso: string) => new Date(iso).toISOString();
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** Still to come, and within so many days. */
const within = (iso: string | null, days: number, now: Date): iso is string => {
  const t = iso ? Date.parse(iso) : NaN;
  return t > now.getTime() && t <= now.getTime() + days * DAY_MS;
};

export type TestStage = "authorise_systems" | "starting_soon" | "testing_ending";

/** Which reminder a test that hasn't finished is due, by its state and dates alone. */
export function testStage(e: Pick<EngagementRow, "state" | "window_start" | "window_end" | "expires_at">, now: Date): TestStage | null {
  if (canAuthorise(e.state) || e.state === "authorised") {
    if (within(e.window_start, START_DAYS, now)) return "starting_soon";
    // An authorisation lasts 30 days at most, so one signed too soon would be no use.
    return canAuthorise(e.state) && e.window_end && within(e.window_start, SIGN_DAYS, now) && !authorisationEndsBeforeWindow(e, now) ? "authorise_systems" : null;
  }
  // A short test would hear that it starts and that it ends almost together.
  const running = e.state === "in_window" && e.window_start !== null && Date.parse(e.window_start) <= now.getTime() - WINDOW_END_DAYS * DAY_MS;
  return running && within(e.window_end, WINDOW_END_DAYS, now) ? "testing_ending" : null;
}

/** `unsigned`: systems in scope the customer hasn't authorised on the terms as they stand. */
export type TestFacts = { systems: number; unsigned: number; todo: number };

export function testReminder(e: EngagementRow, stage: TestStage, f: TestFacts): Reminder | null {
  const start = e.window_start as string;
  if (stage === "testing_ending") {
    const end = e.window_end as string;
    return { event: stage, subject: stamp(end), detail: `The testing window closes on ${when(end)}. Nothing is tested after that. If something still needs testing, message us on your engagement page before then.`, team: `The testing window closes on ${when(end)}`, testers: `The testing window closes on ${when(end)}. Stop anything you are running by then.` };
  }
  const which = f.unsigned < f.systems ? `${f.unsigned} of the ${f.systems} systems` : f.systems === 1 ? "The system" : `All ${f.systems} systems`;
  const unsigned = `${which} in scope still ${f.unsigned === 1 ? "needs" : "need"} you to authorise testing`;
  if (stage === "authorise_systems") {
    if (f.unsigned === 0) return null;
    return { event: stage, subject: `${stamp(start)} ${stamp(e.window_end as string)}`, detail: `Testing is planned to start on ${when(start)}, and you can sign for it now. ${unsigned}. It can't start until you have.` };
  }
  const waiting = canAuthorise(e.state);
  const lines = [`Testing is due to start on ${when(start)}.`];
  if (waiting && f.systems === 0) lines.push("No systems have been agreed yet, and it can't start until they are.");
  else if (waiting && f.unsigned > 0) lines.push(`${unsigned}. It can't start until you have.`);
  if (isPaused(e)) lines.push("It is paused at the moment, so nothing will run until that is lifted.");
  if (f.todo > 0) lines.push(`${count(f.todo, "thing")} on your getting-ready list ${f.todo === 1 ? "is" : "are"} still open.`);
  const blocked = waiting ? (f.systems === 0 ? ", and no systems are in scope" : f.unsigned > 0 ? `, and the customer hasn't authorised ${count(f.unsigned, "system")}` : ", and we haven't marked it as authorised") : "";
  return { event: stage, subject: stamp(start), detail: lines.join(" "), team: `Testing is due to start on ${when(start)}${blocked}`, ...(waiting ? {} : { testers: `Testing is due to start on ${when(start)}. Check the scope and the testing times before you begin.` }) };
}

export type OpenRetest = { id: string; engagement_id: string; planned_for: string | null; authorised_until: string };

export function retestReminder(r: OpenRetest, now: Date): Reminder | null {
  if (within(r.planned_for, RETEST_PLANNED_DAYS, now)) {
    const at = when(r.planned_for);
    return { event: "retest_planned", subject: `${r.id} ${stamp(r.planned_for)}`, detail: `We plan to test your fixes again on ${at}. If that no longer suits you, message us or cancel it on your engagement page.`, team: `A retest is planned for ${at}`, testers: `A retest is planned for ${at}.` };
  }
  // A date still to come is never after the permission ends, so there is nothing to chase.
  if (r.planned_for && Date.parse(r.planned_for) > now.getTime()) return null;
  if (!within(r.authorised_until, RETEST_ENDING_DAYS, now)) return null;
  const until = when(r.authorised_until);
  return { event: "retest_ending", subject: `${r.id} ${stamp(r.authorised_until)}`, detail: `Your permission to test your fixes again ends on ${until}, and no result is recorded yet. If it isn't done by then, we'll need your permission again before we test.`, team: `Permission for a retest ends on ${until}, and no result is recorded` };
}

/** `waiting`: findings a retest could check, and how many of those are marked as fixed. */
export function askReminder(terms: { left: number; askBefore: string | null; problem: string | null }, waiting: { open: number; markedFixed: number }, used: number, now: Date): Reminder[] {
  if (terms.problem || !terms.askBefore || waiting.open === 0) return [];
  const left = `You have ${count(terms.left, "retest")} left, and can ask until ${day(terms.askBefore)}.`;
  const ready = waiting.markedFixed === waiting.open;
  const out: Reminder[] = [];
  // Once for each retest: after one that found something still there, they fix it and are told again.
  if (ready) out.push({ event: "retest_available", subject: `ready ${used}`, detail: `Everything left to fix from this test is marked as fixed, but nobody has checked it. Ask for a retest and we'll look again. ${left}` });
  if (within(terms.askBefore, ready ? RETEST_ASK_READY_DAYS : RETEST_ASK_DAYS, now)) {
    out.push({ event: "retest_available", subject: `ending ${stamp(terms.askBefore)}`, detail: `${count(waiting.open, "finding")} from this test ${waiting.open === 1 ? "isn't" : "aren't"} confirmed as fixed. ${left}` });
  }
  return out;
}

type Report = { id: string; engagement_id: string; published_at: string | null };
type Terms = EngagementRow & { retests_included: number; retest_days: number };
export type ReminderSummary = { tests: number; sent: number; errors: string[] };

const must = <T>(r: { ok: true; rows: T[] } | { ok: false; error: { message: string } }, what: string): T[] => {
  if (!r.ok) throw new Error(`Could not read ${what}: ${r.error.message}`);
  return r.rows;
};

async function testFacts(admin: SupabaseClient, e: EngagementRow, stage: TestStage, now: Date): Promise<TestFacts> {
  if (stage === "testing_ending") return { systems: 0, unsigned: 0, todo: 0 };
  const [hosts, ready] = await Promise.all([loadIncludedHostFacts(admin, e, now), loadReadiness(admin, e.id)]);
  if (hosts.status !== "ok" || !ready.ok) throw new Error("the systems in scope, or the getting-ready list, could not be read");
  const end = Date.parse(e.window_end ?? "");
  const signed = hosts.data.filter((h) => h.authorizationLinkedAndCurrent && h.consentCoversTerms && !(Date.parse(h.authorizationExpiresAt ?? "") < end));
  return { systems: hosts.data.length, unsigned: hosts.data.length - signed.length, todo: ready.data.filter((i) => i.status === "todo").length };
}

/** What a retest of this test could check, among the findings still to be dealt with. */
async function retestable(admin: SupabaseClient, e: EngagementRow, findings: readonly TestFinding[]): Promise<{ open: number; markedFixed: number }> {
  const states = findings.filter((f) => f.engagementId === e.id && f.severity !== "info" && canRetestItem({ outcome: "confirmed", retest_status: f.retest })).map((f) => ({ host: f.host, state: currentTestState(f, Boolean(f.work?.assignee)).state }));
  const open = states.filter((s) => UNFINISHED.has(s.state));
  if (open.length === 0) return { open: 0, markedFixed: 0 };
  // A retest can't widen the scope, so a system taken out of it can't be asked for.
  const scope = await loadScope(admin, e.id);
  if (scope.status !== "ok") throw new Error("the systems in scope could not be read");
  const inScope = new Set(scope.data.filter((h) => h.included).map((h) => h.host));
  const these = open.filter((s) => inScope.has(s.host));
  return { open: these.length, markedFixed: these.filter((s) => s.state === "fixed_unchecked").length };
}

/** Tells the customer, then us and the testers, and answers whether it went. Only the first to send it tells anybody. */
async function send(admin: SupabaseClient, e: EngagementRow, r: Reminder, now: Date, out: ReminderSummary): Promise<boolean> {
  const result = await remindCustomer(admin, e, r.event, r.subject, r.detail);
  if (result === "failed") out.errors.push(`a ${r.event} reminder wasn't sent`);
  if (result !== "sent") return false;
  out.sent++;
  if (r.team && !(await notifyTeam(e.reference, r.team))) out.errors.push(`our copy of a ${r.event} reminder wasn't sent`);
  if (r.testers) await notifyTesters(admin, e, "a date is coming up", r.testers, now);
  return true;
}

export async function sendEngagementReminders(admin: SupabaseClient, now = new Date()): Promise<ReminderSummary> {
  const rows = must(await readAllRows<Terms>(() => admin.from("engagements").select(`${ENGAGEMENT_COLUMNS}, retests_included, retest_days`).neq("state", "aborted")), "the engagements");
  const out: ReminderSummary = { tests: rows.length, sent: 0, errors: [] };
  /** One test that can't be read doesn't cost the others their reminders. */
  const each = async (what: string, go: () => Promise<void>) => go().catch((err: Error) => void out.errors.push(`${what}: ${err.message}`));

  for (const e of rows) {
    const stage = testStage(e, now);
    if (!stage) continue;
    await each("a test's dates", async () => {
      const r = testReminder(e, stage, await testFacts(admin, e, stage, now));
      if (r) await send(admin, e, r, now, out);
    });
  }

  const byId = new Map(rows.map((e) => [e.id, e]));
  const retests = must(await readAllRows<OpenRetest & { status: string }>(() => admin.from("engagement_retests").select("id, engagement_id, status, planned_for, authorised_until")), "the retests");
  for (const r of retests) {
    const e = byId.get(r.engagement_id);
    const due = e && r.status === "requested" ? retestReminder(r, now) : null;
    if (e && due) await each("a retest's dates", async () => void (await send(admin, e, due, now, out)));
  }

  const reports = must(await readAllRows<Report>(() => admin.from("engagement_reports").select("id, engagement_id, published_at").in("status", ["published", "acknowledged"])), "the reports");
  const findings = new Map<string, Promise<TestFinding[]>>();
  for (const report of reports) {
    const e = byId.get(report.engagement_id);
    if (!e) continue;
    const statuses = retests.filter((r) => r.engagement_id === e.id).map((r) => r.status);
    const terms = retestTerms({ state: e.state, included: e.retests_included, days: e.retest_days, publishedAt: report.published_at, statuses, now });
    if (terms.problem) continue;
    await each("whether a retest can be asked for", async () => {
      if (!findings.has(e.owner)) findings.set(e.owner, loadTestFindings(admin, e.owner, now));
      const waiting = await retestable(admin, e, await findings.get(e.owner)!);
      // The first that hasn't gone yet: never two on one day.
      for (const r of askReminder(terms, waiting, terms.included - terms.left, now)) if (await send(admin, e, r, now, out)) break;
    });
  }
  return out;
}
