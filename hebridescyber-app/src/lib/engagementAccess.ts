// Who may open an engagement from a customer route: its owner, from a logged-in
// session (never an API key), or an admin. Someone else's engagement answers
// 404, like one that doesn't exist.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin } from "./adminAuth";
import { supabaseAdmin, type ApiCaller } from "./apiAuth";
import { auditEvidenceRead } from "./engagementHandling";
import { loadEngagement, sendEngagementFailure, type EngagementRow } from "./engagements";
import { isUuid } from "./exploitabilityApi";

export type EngagementAccess = { engagement: EngagementRow; callerId: string; isOwner: boolean };

/**
 * The engagement in `req.query.id`, or null once an answer has been sent. The
 * route authenticates the caller itself (authenticateApiRequest), so the
 * route-protection check (rate-limit-coverage.test.ts) sees it in the route.
 */
export async function resolveEngagementAccess(
  req: NextApiRequest,
  res: NextApiResponse,
  route: string,
  caller: ApiCaller | null,
  words: { notFound: string; keyRefused: string } = {
    notFound: "Engagement not found.",
    keyRefused: "Engagements can only be used from a logged-in session, not with an API key.",
  },
): Promise<EngagementAccess | null> {
  if (!caller) {
    res.status(401).json({ error: "Unauthorized" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: words.keyRefused });
    return null;
  }
  const id = req.query.id;
  if (!isUuid(id)) {
    res.status(404).json({ error: words.notFound });
    return null;
  }
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status !== "ok") {
    sendEngagementFailure(res, route, loaded);
    return null;
  }
  const isOwner = loaded.data.owner === caller.ownerId;
  if (!isOwner) {
    if (!(await requireAdmin(req))) {
      res.status(404).json({ error: words.notFound });
      return null;
    }
    await auditEvidenceRead(supabaseAdmin, caller.ownerId, id, route);
  }
  return { engagement: loaded.data, callerId: caller.ownerId, isOwner };
}
