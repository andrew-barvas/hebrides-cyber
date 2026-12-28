// POST /api/scans/[id]/cancel: the account owner, or a team admin or
// developer, cancels a scan that hasn't finished (src/lib/scanCancel.ts).
// 200 { state: "cancelled" } when it never started, 202 { state: "stopping" }
// while a running one stops.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { checkRateLimit } from "@/lib/rateLimit";
import { requestCancel } from "@/lib/scanCancel";
import { callerCanActFor } from "@/lib/teamAccess";

const ROUTE = "scans/[id]/cancel";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  const limit = await checkRateLimit(caller.ownerId, "scan-cancel");
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded — try again later", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const scanId = req.query.id as string;
  const { data: scan, error } = await supabaseAdmin.from("scans").select("id, owner").eq("id", scanId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not read this scan. Try again." });
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  if (!(await callerCanActFor(supabaseAdmin, caller.ownerId, scan.owner))) return res.status(403).json({ error: "Forbidden" });

  let state;
  try {
    state = await requestCancel(supabaseAdmin, scanId, new Date());
  } catch (err) {
    if (isMissingSchemaError(err as { code?: string })) return res.status(503).json({ error: "Cancelling a scan isn't available yet." });
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not cancel this scan. Try again." });
  }
  if (state === "finished") return res.status(409).json({ error: "This scan has already finished." });
  if (state === "unstarted") return res.status(409).json({ error: "This scan hasn't started, so there is nothing to cancel." });
  if (state === "recheck") return res.status(409).json({ error: "This is a quick recheck of one thing, so it can't be cancelled. It finishes on its own." });

  await logAuditEvent(supabaseAdmin, { ownerId: scan.owner, actorId: caller.ownerId, action: "scan.cancelled", resourceType: "scan", resourceId: scanId, metadata: { state } });
  return res.status(state === "stopping" ? 202 : 200).json({ state });
}
