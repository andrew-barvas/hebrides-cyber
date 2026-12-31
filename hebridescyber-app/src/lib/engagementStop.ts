// What the routes that stop or pause a test share: who may, and trying again.
import type { NextApiRequest } from "next";
import { requireAdmin } from "./adminAuth";
import type { ApiCaller } from "./apiAuth";
import { requireTester } from "./engagementStaff";
import type { EngagementResult } from "./engagements";

export type Stopper = { id: string; as: "customer" | "admin" | "tester" };

/** The customer, an admin, or a tester assigned to it. Null: answer as if it doesn't exist. */
export async function whoMayStop(req: NextApiRequest, caller: Pick<ApiCaller, "ownerId">, engagement: { id: string; owner: string }): Promise<Stopper | null> {
  if (engagement.owner === caller.ownerId) return { id: caller.ownerId, as: "customer" };
  const adminId = await requireAdmin(req);
  if (adminId) return { id: adminId, as: "admin" };
  // Anyone testing it can stop it too: safety comes first.
  // Asked twice: null also means the check itself failed, and a passing fault mustn't stand in the way.
  const tester = (await requireTester(req, engagement.id)) ?? (await requireTester(req, engagement.id));
  return tester?.assignments.length ? { id: tester.id, as: "tester" } : null;
}

/** One more try when a read or write fails: a passing fault mustn't leave testing running. */
export async function twice<T>(go: (previous: EngagementResult<T> | null) => Promise<EngagementResult<T>>): Promise<EngagementResult<T> & { retried: boolean }> {
  const attempt = (previous: EngagementResult<T> | null) => go(previous).catch((e: Error): EngagementResult<T> => ({ status: "error", error: { message: e.message } }));
  const first = await attempt(null);
  if (first.status === "ok" || first.status === "not_found") return { ...first, retried: false };
  return { ...(await attempt(first)), retried: true };
}
