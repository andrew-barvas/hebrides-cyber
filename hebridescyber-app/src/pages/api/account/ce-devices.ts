// GET /api/account/ce-devices → { evidence: DeviceCeEvidence | null }
// What the caller's own devices report about their Cyber Essentials answers
// (src/lib/deviceAgent/ceEvidence.ts). Null: no device has been added.
// Session only, on the plans that have the device agent. Devices that can't be
// read are an error, so the page can say so rather than look clean.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { deviceAgentGate } from "@/lib/deviceAgent/access";
import { loadCeDevices } from "@/lib/deviceAgent/ceEvidence";

const ROUTE = "account/ce-devices";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "This can only be read from a logged-in session, not with an API key." });

  const gate = await deviceAgentGate(supabaseAdmin, caller.ownerId);
  if (gate === "error") return respondInternalError(res, ROUTE, { message: "plan lookup failed" });
  if (gate === "denied") return res.status(403).json({ error: "Device evidence needs a Pro plan or above.", code: "plan_required" });

  const read = await loadCeDevices(supabaseAdmin, caller.ownerId, new Date());
  if (!read.ok) return respondInternalError(res, ROUTE, read.error);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ evidence: read.evidence });
}
