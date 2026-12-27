// GET /api/account/usage: what the caller's own account uses, this month and
// last (CO-01, src/lib/accountUsage.ts). Session only. Takes no ID.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { loadAccountUsage } from "@/lib/accountUsage";
import { respondInternalError } from "@/lib/apiError";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Usage can only be read when signed in, not with an API key." });
  res.setHeader("Cache-Control", "private, no-store");
  try {
    return res.status(200).json(await loadAccountUsage(supabaseAdmin, caller.ownerId));
  } catch (err) {
    return respondInternalError(res, "account/usage", err as Error, { publicMessage: "We couldn't load your usage. Please try again." });
  }
}
