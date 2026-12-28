// A penetration-test finding the customer has decided not to fix for now, with
// why, who decided and when they will look again (migration 171).
//
//   - Only the customer decides. We can read it.
//   - It takes the finding off the work list until the review date. Then the
//     finding is back by itself: nothing has to run for that to happen.
//   - A retest that shows it fixed wins, and one that comes back after being
//     fixed needs a new decision (loadTestFindings, workList.ts).
//   - Deciding again ends the last decision. Every one is kept.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import type { FindingSeverity } from "./findingsView";
import { readAllRows } from "./pagedRead";
import { isConfirmedFixed, loadTestFindings } from "./workList";

export const RISK_MAX_DAYS = 365;
export const RISK_REASON_CHARS = 1000;
export const RISK_REASON_MIN = 10;

export type RiskDecision = { id: string; reason: string; name: string; role: string; reviewOn: string; decidedAt: string; endedAt: string | null };
export type FindingRisk = {
  id: string;
  host: string;
  title: string;
  severity: FindingSeverity;
  /** A retest showed it to be fixed: nothing to accept. */
  fixed: boolean;
  accepted: RiskDecision | null;
  /** It was accepted, and its review date has passed. */
  reviewDue: boolean;
  /** Newest first. */
  history: RiskDecision[];
};

type Row = { id: string; host: string; check_id: string; reason: string; accepted_by_name: string; accepted_by_role: string; review_on: string; created_at: string; ended_at: string | null };
type Engagement = { id: string; owner: string };
type Refused = { ok: true; data: { refused: string } };
const refused = (why: string): Refused => ({ ok: true, data: { refused: why } });

async function load(admin: SupabaseClient, e: Engagement): Promise<Loaded<Array<FindingRisk & { checkId: string }>>> {
  const rows = await readAllRows<Row>(() => admin.from("engagement_risk_decisions").select("id, host, check_id, reason, accepted_by_name, accepted_by_role, review_on, created_at, ended_at").eq("engagement_id", e.id));
  if (!rows.ok) return { ok: false, error: rows.error };
  let found;
  try {
    found = (await loadTestFindings(admin, e.owner)).filter((f) => f.engagementId === e.id);
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
  return {
    ok: true,
    data: found.map((f) => {
      const history = rows.rows
        .filter((r) => r.host === f.host && r.check_id === f.check_id)
        .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
        .map((r): RiskDecision => ({ id: r.id, reason: r.reason, name: r.accepted_by_name, role: r.accepted_by_role, reviewOn: r.review_on, decidedAt: r.created_at, endedAt: r.ended_at ?? null }));
      const open = history.find((d) => d.endedAt === null) ?? null;
      const fixed = isConfirmedFixed(f);
      const accepted = !fixed && f.accepted ? open : null;
      return { id: f.id, checkId: f.check_id, host: f.host, title: f.title, severity: f.severity, fixed, accepted, reviewDue: !fixed && open !== null && accepted === null, history };
    }),
  };
}

export async function loadRisks(admin: SupabaseClient, e: Engagement): Promise<Loaded<FindingRisk[]>> {
  const r = await load(admin, e);
  return r.ok ? { ok: true, data: r.data.map(({ checkId: _checkId, ...f }) => f) } : r;
}

export async function acceptRisk(admin: SupabaseClient, e: Engagement, d: { findingId: string; reason: string; name: string; role: string; reviewOn: string; by: string }): Promise<Loaded<{ severity: FindingSeverity }> | Refused> {
  const loaded = await load(admin, e);
  if (!loaded.ok) return loaded;
  const f = loaded.data.find((x) => x.id === d.findingId);
  if (!f || f.fixed) return refused("That finding has changed. Reload and choose again.");
  if (f.accepted) return refused("That risk is already accepted. End the decision first to make a new one.");
  const now = new Date().toISOString();
  // One whose review date has passed is still open in the database until now.
  const ended = await admin.from("engagement_risk_decisions").update({ ended_at: now }).eq("engagement_id", e.id).eq("host", f.host).eq("check_id", f.checkId).is("ended_at", null);
  if (ended.error) return { ok: false, error: ended.error };
  const { error } = await admin
    .from("engagement_risk_decisions")
    .insert({ engagement_id: e.id, owner: e.owner, host: f.host, check_id: f.checkId, reason: d.reason, accepted_by: d.by, accepted_by_name: d.name, accepted_by_role: d.role, review_on: d.reviewOn, created_at: now, ended_at: null });
  // 23505: someone else decided a moment ago.
  if (error?.code === "23505") return refused("Someone else has just decided this one. Reload to see it.");
  return error ? { ok: false, error } : { ok: true, data: { severity: f.severity } };
}

export async function endRisk(admin: SupabaseClient, e: Engagement, decisionId: string): Promise<Loaded<null> | Refused> {
  const { data, error } = await admin.from("engagement_risk_decisions").update({ ended_at: new Date().toISOString() }).eq("engagement_id", e.id).eq("id", decisionId).is("ended_at", null).select("id");
  if (error) return { ok: false, error };
  return data?.length ? { ok: true, data: null } : refused("That decision has already ended. Reload to see where it is.");
}
