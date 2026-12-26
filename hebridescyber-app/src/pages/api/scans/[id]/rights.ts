// GET /api/scans/<id>/rights: what the caller may do with this scan
// (src/lib/scanRights.ts), so its page offers nothing that would be refused.
// Anyone with no way to see the scan gets the same 404 as for one that isn't
// there. Session only: an API key has no page.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { scanActions, type ScanRights } from "@/lib/scanRights";
import { accountRole } from "@/lib/teamAccess";
import { TICKET_PROVIDERS } from "@/lib/ticketProviderList";

const ROUTE = "scans/[id]/rights";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "This is for a logged-in session." });

  const scanId = String(req.query.id ?? "");
  if (!UUID.test(scanId)) return res.status(404).json({ error: "Scan not found" });
  const { data: scan, error } = await supabaseAdmin.from("scans").select("id, owner").eq("id", scanId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!scan) return res.status(404).json({ error: "Scan not found" });

  try {
    const role = await accountRole(supabaseAdmin, caller.ownerId, scan.owner);
    if (!role) return res.status(404).json({ error: "Scan not found" });
    const [owner, trackers] = await Promise.all([
      supabaseAdmin.from("users").select("email").eq("id", scan.owner).maybeSingle(),
      supabaseAdmin.from("ticket_integrations").select("provider").eq("owner", scan.owner).in("provider", [...TICKET_PROVIDERS]).limit(1),
    ]);
    if (owner.error) throw new Error(owner.error.message);
    if (trackers.error) throw new Error(trackers.error.message);
    const rights: ScanRights = { role, ownerEmail: (owner.data as { email: string | null } | null)?.email ?? null, actions: scanActions(role), ticketing: (trackers.data ?? []).length > 0 };
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json(rights);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not check what your role allows." });
  }
}
