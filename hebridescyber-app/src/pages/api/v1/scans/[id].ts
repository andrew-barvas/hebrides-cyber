// GET /api/v1/scans/{id} — full scan result, with each finding tagged
// new/unchanged relative to the previous scan of the same target.
//
// That per-finding status is the point of this endpoint for CI: it lets a
// pipeline fail only on newly introduced issues instead of the whole existing
// backlog. Gating on total findings would red-line every pipeline on its first
// run, and the check would be disabled the same day.
//
// Each finding also carries `triage` — the owner's current accept-risk /
// false-positive / snooze decision, or null — so CI can ignore what the
// owner has already triaged (action/index.js does).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadScanReport } from "@/lib/scanReportLoader";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });

  const caller = await requireApiScope(req, res, "scans:read");
  if (!caller) return;

  const scanId = req.query.id as string;

  const loaded = await loadScanReport(supabaseAdmin, caller.ownerId, scanId);
  if (loaded.ok) return res.status(200).json(loaded.report);
  if (loaded.status === 500) return respondInternalError(res, "v1/scans/[id]", loaded.cause, { publicMessage: loaded.error });
  return res.status(loaded.status).json({ error: loaded.error });
}
