// GET /api/lookout/reports/<id>/work — where each item of one of the signed-in
// customer's reports stands now (src/lib/lookoutItemWork.ts).
//   → { items: ItemWork[], people, couldNotCheck }
// Apart from the report itself, so a failure here never hides the report. Session
// only, as for the work list. Drafts and other customers' reports answer 404.
// Changes go to each product's own route.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadItemWork } from "@/lib/lookoutItemWork";
import { loadLookoutReport } from "@/lib/lookoutReportVersions";
import { workCaller } from "@/lib/workAccess";

const ROUTE = "lookout/reports/work";
const publicMessage = "Could not read where these stand now.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const me = await workCaller(req, res, "GET", await authenticateApiRequest(req), { max: 600, windowSeconds: 60 * 60 });
  if (!me) return;
  const id = String(req.query.id ?? "");
  const found = await supabaseAdmin.from("lookout_reports").select("id, status").eq("id", id).eq("customer", me).maybeSingle();
  if (found.error) return respondInternalError(res, ROUTE, found.error, { publicMessage });
  const row = found.data as { status: string } | null;
  if (!row || row.status === "draft") return res.status(404).json({ error: "Report not found" });
  try {
    const loaded = await loadLookoutReport(supabaseAdmin, id);
    if (!loaded.ok) return respondInternalError(res, ROUTE, loaded.error, { publicMessage });
    if (!loaded.data) return res.status(404).json({ error: "Report not found" });
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json(await loadItemWork(supabaseAdmin, me, loaded.data.content.items));
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage });
  }
}
