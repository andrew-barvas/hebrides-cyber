// GET /api/agent/history?days=30|90: the account's devices counted by status
// for each day (deviceAgent/history.ts). Session-only, as api/agent/devices.ts is.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { deviceAgentGate } from "@/lib/deviceAgent/access";
import { HISTORY_DAYS, readDeviceHistory } from "@/lib/deviceAgent/history";

const ROUTE = "agent/history";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Device history can only be read from a logged-in session, not with an API key." });

  const days = HISTORY_DAYS.find((d) => String(d) === (req.query.days ?? "30"));
  if (!days) return res.status(400).json({ error: `days must be ${HISTORY_DAYS.join(" or ")}` });

  const gate = await deviceAgentGate(supabaseAdmin, caller.ownerId);
  if (gate === "error") return respondInternalError(res, ROUTE, { message: "plan lookup failed" });
  if (gate === "denied") return res.status(403).json({ error: "Device patch reporting needs a Pro plan or above.", code: "plan_required" });

  const history = await readDeviceHistory(supabaseAdmin, caller.ownerId, days, new Date());
  if (!history.ok) {
    // PGRST202: migration 157 isn't applied yet, so there is no history to show.
    if (history.error.code === "PGRST202" || isMissingSchemaError(history.error)) return res.status(200).json({ days: [] });
    return respondInternalError(res, ROUTE, history.error);
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ days: history.days });
}
