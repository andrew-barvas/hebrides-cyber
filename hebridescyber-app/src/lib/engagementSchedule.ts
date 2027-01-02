// Every test and retest still to be done, in date order, with what needs sorting
// out first (/api/admin/engagement-schedule). Each engagement already warns when
// one of its testers is booked twice (testers.ts); this shows all of them at once,
// counts retests too, and notices a date that moved after someone was assigned.
//
// Reads only. It warns and never refuses: only a person knows whether two tests
// can share a week. A planned retest has a start and no end, so it counts as
// taking the rest of that day.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { formatWhen } from "./engagementStatus";
import type { EngagementState } from "./exploitability/types";
import { chunk, readAllRows } from "./pagedRead";
import { isCurrent, listTesters, type Tester } from "./testers";

const AHEAD: readonly EngagementState[] = ["booked", "scoped", "authorised", "in_window"];
const DAY_MS = 86_400_000;
const SOON_MS = 7 * DAY_MS;

export type PlannedTest = { id: string; reference: string; customer_name: string | null; state: EngagementState; window_start: string | null; window_end: string | null; customer_paused_at: string | null; team_paused_at: string | null };
export type PlannedRetest = { id: string; engagement_id: string; planned_for: string | null; authorised_until: string };
export type ScheduleEntry = {
  key: string;
  kind: "test" | "retest";
  engagementId: string;
  reference: string;
  customer: string | null;
  state: EngagementState;
  paused: boolean;
  start: string | null;
  /** Null for a retest: nobody has said how long it takes. */
  end: string | null;
  testers: string[];
  /** What to sort out, in words. Empty when we found nothing. */
  issues: string[];
};
export type ScheduleInput = { tests: readonly PlannedTest[]; retests: readonly PlannedRetest[]; /** Engagement id → who is on it. */ on: ReadonlyMap<string, readonly Tester[]> };

const when = (iso: string) => formatWhen(iso, "en-GB", "Europe/London");
const day = (date: string) => new Date(date).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
/** Midnight at the end of that day, in the UK. */
function endOfUkDay(iso: string): number {
  const t = Date.parse(iso);
  const [h, m] = new Date(t).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "Europe/London" }).split(":").map(Number);
  return t + DAY_MS - (h * 60 + m) * 60_000;
}

function testIssues(t: PlannedTest, now: number): string[] {
  if (!t.window_start || !t.window_end) return ["No dates set yet."];
  const begins = Date.parse(t.window_start);
  if (Date.parse(t.window_end) < now) return [t.state === "in_window" ? "Its testing window has ended. Move it on, or change the dates." : "Its dates have passed. Set new ones."];
  if (t.state !== "booked" && t.state !== "scoped") return [];
  if (begins <= now) return ["Its dates have begun, and it isn't authorised."];
  return begins - now <= SOON_MS ? ["It starts within a week, and isn't authorised yet."] : [];
}

function retestIssues(r: PlannedRetest, now: number): string[] {
  if (Date.parse(r.authorised_until) < now) return [`The customer's permission ran out on ${when(r.authorised_until)}. Decline it, and ask them to request it again.`];
  if (!r.planned_for) return [`No date set. The customer's permission ends on ${when(r.authorised_until)}.`];
  return Date.parse(r.planned_for) < now ? ["The planned time has passed. Record the results, or set a new date."] : [];
}

/** Something a customer is shown now that will have run out before their test ends. */
function lapses(tester: Tester, end: string): string[] {
  const lastDay = end.slice(0, 10);
  const lasting = new Set(tester.qualifications.filter((q) => isCurrent(q, lastDay)).map((q) => q.title));
  return tester.qualifications.filter((q) => isCurrent(q) && q.expiresOn !== null && q.expiresOn < lastDay && !lasting.has(q.title)).map((q) => `${tester.name}'s ${q.title} runs out on ${day(q.expiresOn!)}, before this ends.`);
}

export function buildSchedule({ tests, retests, on }: ScheduleInput, now: Date = new Date()): ScheduleEntry[] {
  const t0 = now.getTime();
  const byId = new Map(tests.map((t) => [t.id, t]));
  type Work = ScheduleEntry & { from: number | null; to: number | null; who: readonly Tester[] };
  const entry = (t: PlannedTest, over: Pick<Work, "key" | "kind" | "start" | "end" | "from" | "to" | "issues">): Work => {
    const who = on.get(t.id) ?? [];
    const issues = [...over.issues];
    if (who.length === 0) issues.push("Nobody is assigned to it.");
    for (const p of who) if (!p.active) issues.push(`${p.name} is marked as no longer testing.`);
    return { engagementId: t.id, reference: t.reference, customer: t.customer_name, state: t.state, paused: Boolean(t.customer_paused_at || t.team_paused_at), testers: who.map((p) => p.name), who, ...over, issues };
  };

  const all: Work[] = tests
    .filter((t) => AHEAD.includes(t.state))
    .map((t) => {
      const dated = Boolean(t.window_start && t.window_end);
      const work = entry(t, { key: `test-${t.id}`, kind: "test", start: t.window_start, end: t.window_end, from: dated ? Date.parse(t.window_start!) : null, to: dated ? Date.parse(t.window_end!) : null, issues: testIssues(t, t0) });
      if (t.window_end) for (const p of work.who) work.issues.push(...lapses(p, t.window_end));
      return work;
    });
  for (const r of retests) {
    const t = byId.get(r.engagement_id);
    if (!t || t.state === "aborted") continue;
    all.push(entry(t, { key: `retest-${r.id}`, kind: "retest", start: r.planned_for, end: null, from: r.planned_for ? Date.parse(r.planned_for) : null, to: r.planned_for ? endOfUkDay(r.planned_for) : null, issues: retestIssues(r, t0) }));
  }

  for (const a of all) {
    for (const b of all) {
      if (a === b || a.from === null || a.to === null || b.from === null || b.to === null) continue;
      // Over already: there is nothing left to clash with.
      if (a.to < t0 || b.to < t0 || a.from >= b.to || b.from >= a.to) continue;
      for (const p of a.who) if (b.who.some((x) => x.id === p.id)) a.issues.push(`${p.name} is also on ${b.kind === "retest" ? `the retest for ${b.reference}` : b.reference} then.`);
    }
  }
  return all
    .sort((a, b) => (a.from ?? Infinity) - (b.from ?? Infinity) || a.reference.localeCompare(b.reference))
    .map(({ from: _from, to: _to, who: _who, ...shown }) => shown);
}

const COLUMNS = "id, reference, customer_name, state, window_start, window_end, customer_paused_at, team_paused_at";

export async function loadSchedule(admin: SupabaseClient, now: Date = new Date()): Promise<Loaded<ScheduleEntry[]>> {
  const [ahead, waiting] = await Promise.all([
    readAllRows<PlannedTest>(() => admin.from("engagements").select(COLUMNS).in("state", [...AHEAD])),
    readAllRows<PlannedRetest>(() => admin.from("engagement_retests").select("id, engagement_id, planned_for, authorised_until").eq("status", "requested")),
  ]);
  if (!ahead.ok) return { ok: false, error: ahead.error };
  if (!waiting.ok) return { ok: false, error: waiting.error };
  const tests = [...ahead.rows];
  const have = new Set(tests.map((t) => t.id));
  for (const ids of chunk([...new Set(waiting.rows.map((r) => r.engagement_id))].filter((id) => !have.has(id)))) {
    const more = await readAllRows<PlannedTest>(() => admin.from("engagements").select(COLUMNS).in("id", ids));
    if (!more.ok) return { ok: false, error: more.error };
    tests.push(...more.rows);
  }
  if (tests.length === 0) return { ok: true, data: [] };

  const links: Array<{ id: string; engagement_id: string; tester_id: string }> = [];
  for (const ids of chunk(tests.map((t) => t.id))) {
    const read = await readAllRows<{ id: string; engagement_id: string; tester_id: string }>(() => admin.from("engagement_testers").select("id, engagement_id, tester_id").in("engagement_id", ids).is("removed_at", null));
    if (!read.ok) return { ok: false, error: read.error };
    links.push(...read.rows);
  }
  const testers = await listTesters(admin);
  if (!testers.ok) return testers;
  const on = new Map<string, Tester[]>();
  // In the order of the list of testers, which is by name.
  for (const p of testers.data) for (const l of links) if (l.tester_id === p.id) on.set(l.engagement_id, [...(on.get(l.engagement_id) ?? []), p]);
  return { ok: true, data: buildSchedule({ tests, retests: waiting.rows, on }, now) };
}
