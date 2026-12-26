// POST /api/account/monitored-sites { keep: [ids] }: which sites run when the
// plan covers fewer than the account has. The rest are paused, not deleted
// (src/lib/siteLimits.ts).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { chooseMonitoredSites, type ChooseResult } from "@/lib/siteLimits";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ keep: z.array(z.string().uuid()).min(1).max(100) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  let result: ChooseResult;
  try {
    result = await chooseMonitoredSites(supabaseAdmin, caller.ownerId, body.keep);
  } catch (err) {
    return respondInternalError(res, "account/monitored-sites", err as Error, { publicMessage: "Couldn't save which sites to scan." });
  }
  if (result.status === "no_plan") return res.status(403).json({ error: "You need an active plan to scan sites on a schedule." });
  if (result.status === "not_found") return res.status(404).json({ error: "One of those isn't one of your monitored sites. Reload the page and try again." });
  if (result.status === "wrong_number") return res.status(400).json({ error: `Your plan covers ${result.places} of your sites. Choose ${result.places}.` });
  return res.status(200).json({ ok: true });
}
