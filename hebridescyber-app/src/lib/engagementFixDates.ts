// When each penetration-test finding will be fixed, agreed between the customer
// and the testing team, and every date that was offered on the way (migration 139).
//
//   - Either side offers a date; only the other side can agree to it.
//   - An agreed date stands until another is agreed. Moving one needs a reason.
//   - Agreeing also sets the date on the customer's work list. They can work to
//     another one there, and both sides then see that the two differ.
//   - Only confirmed findings the customer has been shown, and not ones a retest
//     has shown to be fixed.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import type { FindingSeverity } from "./findingsView";
import { chunk, readAllRows } from "./pagedRead";
import { isConfirmedFixed, loadTestFindings, saveTestWork } from "./workList";

export const FIX_DATE_MAX_DAYS = 730;
export const FIX_DATE_NOTE_CHARS = 500;
/** Offers one engagement holds: far more than any real conversation. */
export const MAX_FIX_DATES = 2000;

export type FixDateOffer = { id: string; dueOn: string; note: string; fromTeam: boolean; offeredAt: string; agreedAt: string | null };
export type FindingFixDate = {
  id: string;
  host: string;
  title: string;
  severity: FindingSeverity;
  /** A retest showed it to be fixed: nothing left to agree. */
  fixed: boolean;
  agreed: { dueOn: string; agreedAt: string; late: boolean } | null;
  /** The newest offer, while the other side hasn't answered it. */
  open: FixDateOffer | null;
  /** What the customer's team is working to, when it isn't the agreed date. */
  workDue: string | null;
  /** Newest first, agreed or not. */
  history: FixDateOffer[];
};

type Row = { id: string; host: string; check_id: string; due_on: string; note: string; from_team: boolean; created_at: string; agreed_at: string | null };
type Engagement = { id: string; owner: string };
type Refused = { ok: true; data: { refused: string } };
const refused = (why: string): Refused => ({ ok: true, data: { refused: why } });

type Loading = FindingFixDate & { checkId: string };

async function load(admin: SupabaseClient, e: Engagement, now: Date): Promise<Loaded<{ findings: Loading[]; count: number }>> {
  const rows = await readAllRows<Row>(() => admin.from("engagement_fix_dates").select("id, host, check_id, due_on, note, from_team, created_at, agreed_at").eq("engagement_id", e.id));
  if (!rows.ok) return { ok: false, error: rows.error };
  let found;
  try {
    found = (await loadTestFindings(admin, e.owner)).filter((f) => f.engagementId === e.id);
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
  const offers = new Map<string, Row[]>();
  for (const r of rows.rows) offers.set(`${r.host} ${r.check_id}`, [...(offers.get(`${r.host} ${r.check_id}`) ?? []), r]);
  const today = now.toISOString().slice(0, 10);
  const findings = found.map((f): Loading => {
    const history = (offers.get(`${f.host} ${f.check_id}`) ?? [])
      .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
      .map((r) => ({ id: r.id, dueOn: r.due_on, note: r.note, fromTeam: r.from_team, offeredAt: r.created_at, agreedAt: r.agreed_at ?? null }));
    // Dates from before it came back were about the last time.
    const current = f.returned ? history.filter((o) => Date.parse(o.offeredAt) > Date.parse(f.returned!.at)) : history;
    const agreed = current.find((o) => o.agreedAt !== null);
    const fixed = isConfirmedFixed(f);
    const workDue = f.work?.due_on ?? null;
    return {
      id: f.id,
      checkId: f.check_id,
      host: f.host,
      title: f.title,
      severity: f.severity,
      fixed,
      agreed: agreed ? { dueOn: agreed.dueOn, agreedAt: agreed.agreedAt!, late: !fixed && !f.accepted && agreed.dueOn < today } : null,
      open: !fixed && current[0] && current[0].agreedAt === null ? current[0] : null,
      workDue: agreed && workDue !== agreed.dueOn ? workDue : null,
      history,
    };
  });
  return { ok: true, data: { findings, count: rows.rows.length } };
}

export async function loadFixDates(admin: SupabaseClient, e: Engagement, now: Date = new Date()): Promise<Loaded<FindingFixDate[]>> {
  const r = await load(admin, e, now);
  return r.ok ? { ok: true, data: r.data.findings.map(({ checkId: _checkId, ...f }) => f) } : r;
}

/** Offers one date for each finding. `firstWaiting`: nothing from this side was waiting before, so the other side should be told. */
export async function offerFixDate(
  admin: SupabaseClient,
  e: Engagement,
  o: { findingIds: string[]; dueOn: string; note: string; fromTeam: boolean; by: string; now?: Date },
): Promise<Loaded<{ offered: number; firstWaiting: boolean }> | Refused> {
  const now = o.now ?? new Date();
  const loaded = await load(admin, e, now);
  if (!loaded.ok) return loaded;
  const wanted = new Set(o.findingIds);
  const chosen = loaded.data.findings.filter((f) => wanted.has(f.id));
  if (chosen.length !== wanted.size || chosen.some((f) => f.fixed)) return refused("One of those findings has changed. Reload and choose again.");
  if (!o.note && chosen.some((f) => f.agreed)) return refused("Say why the agreed date is moving.");
  if (loaded.data.count + chosen.length > MAX_FIX_DATES) return refused("This engagement can't hold any more dates. Please send a message instead.");
  const { error } = await admin.from("engagement_fix_dates").insert(
    chosen.map((f) => ({ engagement_id: e.id, owner: e.owner, host: f.host, check_id: f.checkId, due_on: o.dueOn, note: o.note, from_team: o.fromTeam, proposed_by: o.by, created_at: now.toISOString(), agreed_at: null })),
  );
  if (error) return { ok: false, error };
  return { ok: true, data: { offered: chosen.length, firstWaiting: !loaded.data.findings.some((f) => f.open?.fromTeam === o.fromTeam) } };
}

/** Agrees to the other side's newest offers. `workListSaved` false: agreed, but the work list still has the old date. */
export async function agreeFixDates(admin: SupabaseClient, e: Engagement, a: { offerIds: string[]; byTeam: boolean; by: string; now?: Date }): Promise<Loaded<{ agreed: number; workListSaved: boolean }> | Refused> {
  const now = a.now ?? new Date();
  const loaded = await load(admin, e, now);
  if (!loaded.ok) return loaded;
  const wanted = new Set(a.offerIds);
  const chosen = loaded.data.findings.filter((f) => f.open && f.open.fromTeam !== a.byTeam && wanted.has(f.open.id));
  if (chosen.length !== wanted.size) return refused("That date has been changed or already answered. Reload to see where it is.");
  if (chosen.some((f) => f.open!.dueOn < now.toISOString().slice(0, 10))) return refused("That date has passed. Please suggest a new one.");
  const done = new Set<string>();
  for (const part of chunk([...wanted])) {
    const { data, error } = await admin
      .from("engagement_fix_dates")
      .update({ agreed_at: now.toISOString(), agreed_by: a.by })
      .eq("engagement_id", e.id)
      .in("id", part)
      .is("agreed_at", null)
      .select("id");
    if (error) return { ok: false, error };
    for (const r of (data ?? []) as Array<{ id: string }>) done.add(r.id);
  }
  // Someone may have suggested another date while this was being saved. Nobody
  // is held to one that was replaced, so the answer is taken back.
  const after = await load(admin, e, now);
  if (!after.ok) return after;
  const replaced = after.data.findings.flatMap((f) => (f.history[0] && !done.has(f.history[0].id) ? f.history.filter((o) => done.has(o.id)).map((o) => o.id) : []));
  for (const part of chunk(replaced)) {
    const { error } = await admin.from("engagement_fix_dates").update({ agreed_at: null, agreed_by: null }).eq("engagement_id", e.id).in("id", part);
    if (error) return { ok: false, error };
    for (const id of part) done.delete(id);
  }
  if (done.size === 0) return refused("That date has been changed or already answered. Reload to see where it is.");
  let workListSaved = true;
  for (const f of chosen.filter((c) => done.has(c.open!.id))) {
    const saved = await saveTestWork(admin, { owner: e.owner, engagementId: e.id, host: f.host, checkId: f.checkId, by: a.by, change: { due_on: f.open!.dueOn }, now });
    if (!saved.ok) {
      console.error("[engagement-fix-dates] the work list could not be updated:", saved.error.message);
      workListSaved = false;
    }
  }
  return { ok: true, data: { agreed: done.size, workListSaved } };
}
