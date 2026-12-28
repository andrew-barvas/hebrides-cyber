// Who tests, what they hold and which engagements they're on (migration 168).
//
//   - A qualification reaches a customer only once someone has recorded the date
//     they checked its proof, and only until it runs out. Its number never does.
//   - Being booked twice is a warning, not a refusal. An engagement with no dates
//     is said to have none: it isn't shown as clear.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import type { EngagementState } from "./exploitability/types";
import { chunk, readAllRows } from "./pagedRead";

export type Qualification = { id: string; title: string; awardedBy: string; reference: string; expiresOn: string | null; checkedOn: string | null };
export type Tester = { id: string; name: string; role: string; active: boolean; qualifications: Qualification[] };
export type Clash = { reference: string; why: "overlaps" | "no_dates" };
export type AssignedTester = { testerId: string; name: string; role: string; clashes: Clash[] };
export type ShownTester = { name: string; role: string; qualifications: Array<Pick<Qualification, "title" | "awardedBy" | "expiresOn" | "checkedOn">> };

type TesterRow = { id: string; name: string; role: string; active: boolean };
type QualificationRow = { id: string; tester_id: string; title: string; awarded_by: string; reference: string; expires_on: string | null; checked_on: string | null };

const today = () => new Date().toISOString().slice(0, 10);
/** Proved, and still in date. */
export const isCurrent = (q: Pick<Qualification, "checkedOn" | "expiresOn">, on = today()): boolean => q.checkedOn !== null && (q.expiresOn === null || q.expiresOn >= on);

export async function listTesters(admin: SupabaseClient, ids?: string[]): Promise<Loaded<Tester[]>> {
  const testers = await readAllRows<TesterRow>(() => {
    const q = admin.from("testers").select("id, name, role, active");
    return ids ? q.in("id", ids) : q;
  });
  if (!testers.ok) return { ok: false, error: testers.error };
  const held = await readAllRows<QualificationRow>(() => {
    const q = admin.from("tester_qualifications").select("id, tester_id, title, awarded_by, reference, expires_on, checked_on");
    return ids ? q.in("tester_id", ids) : q;
  });
  if (!held.ok) return { ok: false, error: held.error };
  return {
    ok: true,
    data: testers.rows
      .map((t) => ({
        id: t.id,
        name: t.name,
        role: t.role,
        active: t.active,
        qualifications: held.rows.filter((q) => q.tester_id === t.id).map((q) => ({ id: q.id, title: q.title, awardedBy: q.awarded_by, reference: q.reference, expiresOn: q.expires_on ?? null, checkedOn: q.checked_on ?? null })),
      }))
      .sort((a, b) => a.name.localeCompare(b.name)),
  };
}

async function assignedIds(admin: SupabaseClient, engagementId: string): Promise<Loaded<string[]>> {
  const { data, error } = await admin.from("engagement_testers").select("tester_id").eq("engagement_id", engagementId).is("removed_at", null);
  return error ? { ok: false, error } : { ok: true, data: ((data ?? []) as Array<{ tester_id: string }>).map((r) => r.tester_id) };
}

/** What the customer sees. */
export async function testersForCustomer(admin: SupabaseClient, engagementId: string): Promise<Loaded<ShownTester[]>> {
  const ids = await assignedIds(admin, engagementId);
  if (!ids.ok) return ids;
  if (ids.data.length === 0) return { ok: true, data: [] };
  const testers = await listTesters(admin, ids.data);
  if (!testers.ok) return testers;
  return {
    ok: true,
    data: testers.data.map((t) => ({ name: t.name, role: t.role, qualifications: t.qualifications.filter((q) => isCurrent(q)).map(({ title, awardedBy, expiresOn, checkedOn }) => ({ title, awardedBy, expiresOn, checkedOn })) })),
  };
}

export type Booking = { id: string; reference: string; state: EngagementState; window_start: string | null; window_end: string | null };
const TESTING_AHEAD: ReadonlySet<EngagementState> = new Set(["booked", "scoped", "authorised", "in_window"]);

/** Other engagements still to be tested whose dates overlap this one, or that have no dates to compare. */
export function findClashes(mine: Booking, others: readonly Booking[]): Clash[] {
  if (!TESTING_AHEAD.has(mine.state)) return [];
  return others
    .filter((o) => o.id !== mine.id && TESTING_AHEAD.has(o.state))
    .flatMap((o): Clash[] => {
      if (!mine.window_start || !mine.window_end || !o.window_start || !o.window_end) return [{ reference: o.reference, why: "no_dates" }];
      const overlaps = Date.parse(o.window_start) < Date.parse(mine.window_end) && Date.parse(mine.window_start) < Date.parse(o.window_end);
      return overlaps ? [{ reference: o.reference, why: "overlaps" }] : [];
    });
}

export async function assignedTesters(admin: SupabaseClient, engagement: Booking): Promise<Loaded<AssignedTester[]>> {
  const ids = await assignedIds(admin, engagement.id);
  if (!ids.ok) return ids;
  if (ids.data.length === 0) return { ok: true, data: [] };
  const testers = await listTesters(admin, ids.data);
  if (!testers.ok) return testers;
  const all = await readAllRows<{ id: string; tester_id: string; engagement_id: string }>(() => admin.from("engagement_testers").select("id, tester_id, engagement_id").in("tester_id", ids.data).is("removed_at", null));
  if (!all.ok) return { ok: false, error: all.error };
  const bookings = new Map<string, Booking>();
  for (const part of chunk([...new Set(all.rows.map((r) => r.engagement_id))])) {
    const { data, error } = await admin.from("engagements").select("id, reference, state, window_start, window_end").in("id", part);
    if (error) return { ok: false, error };
    for (const b of (data ?? []) as Booking[]) bookings.set(b.id, b);
  }
  return {
    ok: true,
    data: testers.data.map((t) => ({
      testerId: t.id,
      name: t.name,
      role: t.role,
      clashes: findClashes(engagement, all.rows.filter((r) => r.tester_id === t.id).flatMap((r) => bookings.get(r.engagement_id) ?? [])),
    })),
  };
}
