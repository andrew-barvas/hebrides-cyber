// Who on our side may do what on one engagement: an admin, everything; a tester
// assigned to it (migration 172), only what TESTER_MAY lists. The routes testers
// share with admins ask requireEngagementStaff(). Every other admin route asks
// requireAdmin(), which has never heard of testers and refuses them.
//
// The engagement and the action are read from the request here, not passed in, so a
// route can't check one engagement and change another, or forget to check an action.
import type { NextApiRequest, NextApiResponse } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { requireAdmin, supabaseAdmin, twoStepUser } from "./adminAuth";
import { respondInternalError } from "./apiError";
import { isMissingSchemaError } from "./dbErrors";
import { endedAt } from "./engagementHandling";
import { loadTestingWindows, type EngagementRow } from "./engagements";
import { testingAllowedNow } from "./engagementStatus";
import { isUuid } from "./exploitabilityApi";

/** Per route: "read" is GET, anything else is the body's `action`. Not listed, not allowed. */
export const TESTER_MAY = {
  "engagement-progress": ["read", "coverage", "import_findings", "import_results", "add_finding", "edit_finding", "rule_out_finding", "import_activity", "add_activity", "delete_activity"],
  "engagement-threats": ["read"],
  "engagement-screenshots": ["read", "add", "remove"],
  "engagement-handling": ["read", "add", "open"],
  "engagement-leftovers": ["read", "add", "removed"],
} as const satisfies Record<string, readonly string[]>;
export type SharedRoute = keyof typeof TESTER_MAY;

export type Assignment = { id: string; engagement_id: string; may_open_secrets: boolean; ends_at: string };
export type EngagementStaff = { id: string; tester: Assignment | null };

type Ending = Pick<EngagementRow, "state" | "closed_at" | "aborted_at" | "expires_at">;

/**
 * This person's assignments that count now: not past their date, not taken off, and
 * on an engagement that hasn't ended. Throws when they can't be read.
 */
export async function liveAssignments(admin: SupabaseClient, testerId: string, engagementId?: string, now = new Date()): Promise<Assignment[]> {
  let q = admin.from("engagement_tester_access").select("id, engagement_id, may_open_secrets, ends_at").eq("tester_id", testerId).is("removed_at", null).gt("ends_at", now.toISOString());
  if (engagementId) q = q.eq("engagement_id", engagementId);
  const { data, error } = await q;
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw new Error(`could not read a tester's assignments: ${error.message}`);
  }
  const rows = (data ?? []) as Assignment[];
  if (rows.length === 0) return [];
  const found = await admin.from("engagements").select("id, state, closed_at, aborted_at, expires_at").in("id", rows.map((r) => r.engagement_id));
  if (found.error) throw new Error(`could not read a tester's engagements: ${found.error.message}`);
  const open = new Set(((found.data ?? []) as Array<Ending & { id: string }>).filter((e) => !endedAt(e, now)).map((e) => e.id));
  return rows.filter((r) => open.has(r.engagement_id));
}

/** The caller and their live assignments, or null when not signed in as a tester must be. Refuses rather than fails. */
export async function requireTester(req: NextApiRequest, engagementId?: string): Promise<{ id: string; assignments: Assignment[] } | null> {
  try {
    const id = await twoStepUser(req);
    return id ? { id, assignments: await liveAssignments(supabaseAdmin, id, engagementId) } : null;
  } catch (err) {
    console.error("[engagement-staff] refused, because the check failed:", (err as Error).message);
    return null;
  }
}

/** An admin, or a tester who may do this on this engagement. Null: refuse, in the same words whether or not it exists. */
export async function requireEngagementStaff(req: NextApiRequest, route: SharedRoute): Promise<EngagementStaff | null> {
  const adminId = await requireAdmin(req);
  if (adminId) return { id: adminId, tester: null };
  const reading = req.method === "GET";
  const body = (typeof req.body === "object" && req.body !== null ? req.body : {}) as Record<string, unknown>;
  const engagementId = reading ? req.query.engagementId : body.engagementId;
  const action = reading ? "read" : req.method === "POST" ? body.action : null;
  if (!isUuid(engagementId) || typeof action !== "string" || !(TESTER_MAY[route] as readonly string[]).includes(action)) return null;
  const tester = await requireTester(req, engagementId);
  return tester?.assignments.length ? { id: tester.id, tester: tester.assignments[0] } : null;
}

/** Answers a 500. An admin gets the database's own words, as every admin route does; a tester never does. */
export const failFor = (res: NextApiResponse, route: string, tester: Assignment | null) => (error: { message?: string; code?: string } | null | undefined, fallback = "Something went wrong"): void =>
  tester ? respondInternalError(res, route, error) : res.status(500).json({ error: error?.message ?? fallback });

/** Testing is under way, inside the agreed times: the only time a tester may open a password. No if that can't be read. */
export async function testingOpen(admin: SupabaseClient, e: EngagementRow, now: Date): Promise<boolean> {
  if (e.state !== "in_window") return false;
  const windows = await loadTestingWindows(admin, e.id);
  return windows.status === "ok" && testingAllowedNow(e, windows.data, now).allowed;
}
