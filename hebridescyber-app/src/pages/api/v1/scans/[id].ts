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
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadTriageIndexForTarget } from "@/lib/findingTriage";
import { buildScanReport, findPreviousFindings, pendingScanReport } from "@/lib/scanReport";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req, "scans:read");
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  const scanId = req.query.id as string;

  const { data: scan, error: scanError } = await supabaseAdmin
    .from("scans")
    .select("id, owner, target_url, status, created_at")
    .eq("id", scanId)
    .maybeSingle();

  if (scanError) return respondInternalError(res, "v1/scans/[id]", scanError);
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  if (scan.owner !== caller.ownerId) return res.status(403).json({ error: "Forbidden" });

  const { data: result, error: resultError } = await supabaseAdmin
    .from("scan_results")
    .select("results, summary, score, created_at")
    .eq("scan_id", scanId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();

  if (resultError) return respondInternalError(res, "v1/scans/[id]", resultError);
  if (!result) {
    // A CI check passes on "completed" with no findings, so never say that of
    // a scan whose results we don't have.
    if (scan.status === "completed") {
      return respondInternalError(res, "v1/scans/[id]", new Error(`completed scan ${scanId} has no results`), { publicMessage: "This scan's results couldn't be read. Try again." });
    }
    return res.status(200).json(pendingScanReport(scan));
  }

  const [previous, triage] = await Promise.all([
    // Null means "can't tell what is new", which is what a failed read leaves us with.
    findPreviousFindings(supabaseAdmin, scan.owner, scan.id, scan.target_url, scan.created_at).catch(() => null),
    loadTriageIndexForTarget(supabaseAdmin, scan.owner, scan.target_url),
  ]);
  return res.status(200).json(buildScanReport(scan, result, previous, triage.index));
}
