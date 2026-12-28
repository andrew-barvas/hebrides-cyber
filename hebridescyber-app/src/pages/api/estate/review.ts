// POST /api/estate/review { ids, decision: "accepted" | "rejected" | "third_party" }: whether
// hosts we found belong to the account (migration 122, hostReview.ts). The
// account owner or a team admin decides. Accepting a rejected host brings it back.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { decideHosts, loadReviewRows } from "@/lib/hostReview";
import { accountRole } from "@/lib/teamAccess";
import { parseBody } from "@/lib/validate";

const ROUTE = "estate/review";
const schema = z.object({ ids: z.array(z.string().uuid()).min(1).max(100), decision: z.enum(["accepted", "rejected", "third_party"]) }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Sign in to do this." });
  const body = parseBody(schema, req.body, res);
  if (!body) return;

  const ids = [...new Set(body.ids)];
  const found = await loadReviewRows(supabaseAdmin, ids);
  if (!found.ok) return respondInternalError(res, ROUTE, { message: found.error });
  const owner = found.rows[0]?.owner;
  const missing = () => res.status(404).json({ error: "We couldn't find that host." });
  if (!owner || found.rows.length !== ids.length || found.rows.some((r) => r.owner !== owner)) return missing();
  let role: string | null;
  try {
    role = await accountRole(supabaseAdmin, caller.ownerId, owner);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error);
  }
  if (!role) return missing();
  if (role !== "owner" && role !== "admin") return res.status(403).json({ error: "Only the account owner or a team admin can do this." });

  const done = await decideHosts(supabaseAdmin, owner, found.rows, body.decision, caller.ownerId);
  if (!done.ok) return done.status === 500 ? respondInternalError(res, ROUTE, { message: done.error }) : res.status(done.status).json({ error: done.error });
  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: owner,
    action: `discovered_host.${body.decision}`,
    resourceType: "discovered_host",
    resourceId: ids[0],
    metadata: { hosts: done.hosts },
  });
  return res.status(200).json({ ok: true });
}
