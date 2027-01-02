// /api/engagements/<id>/report — the engagement's published report (migration 106).
//   GET  → { report, items, returned }: the included items with their related controls, in priority order, and
//        the fixed ones a regular scan has seen since their retest
//   POST { action: "acknowledge", seen_updated_at } → records "I've read this
//        report", once, for the version they had open, by the engagement's owner (an admin can read but not acknowledge for them).
// A logged-in session only. Drafts, missing reports and other customers'
// engagements answer 404 (engagementReportAccess.ts). Acknowledging is not
// acceptance of any risk.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { withControls } from "@/lib/engagementControls";
import { loadFindingThreats, withCves } from "@/lib/engagementThreats";
import { resolveCustomerReport } from "@/lib/engagementReportAccess";
import { reportScreenshots } from "@/lib/engagementScreenshots";
import { findReturned, type Returned } from "@/lib/testFindingWatch";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/report";
const ackSchema = z.object({ action: z.literal("acknowledge"), seen_updated_at: z.string().max(40).optional() });

/** What the customer sees of each item: no internal scan ids. */
const ITEM_COLUMNS = "id, host, check_id, severity, title, priority, outcome, exploitability_band, evidence, business_impact, remediation, analyst_note, attack_refs, cvss_vector, retest_status, retested_at, found_at";
const REPORT_COLUMNS = "id, status, summary, published_at, acknowledged_at, updated_at, scanner_results";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { report, engagement } = access;

  if (req.method === "GET") {
    const { data: items, error } = await supabaseAdmin.from("engagement_report_items").select(ITEM_COLUMNS).eq("report_id", report.id).eq("included", true).order("priority", { ascending: true });
    if (error) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not load the report" });
    const listed = await withControls(supabaseAdmin, engagement.id, items ?? []);
    if (!listed.ok) return respondInternalError(res, ROUTE, listed.error, { publicMessage: "Could not load the report" });
    const known = await withCves(supabaseAdmin, engagement.id, listed.data);
    if (!known.ok) return respondInternalError(res, ROUTE, known.error, { publicMessage: "Could not load the report" });
    const threats = await loadFindingThreats(supabaseAdmin, engagement.owner, known.data as Array<{ id: string; host: string; cve_ids: string[] }>);
    // The report still opens. Null, so the page can say it doesn't know.
    if (!threats.ok) console.error(`[${ROUTE}] Threat Watch could not be read:`, threats.error.message);
    const shots = await reportScreenshots(supabaseAdmin, engagement.id);
    if (!shots.ok) return respondInternalError(res, ROUTE, shots.error, { publicMessage: "Could not load the report" });
    // The same ones the work list can put back (workList.ts).
    const fixed = (items ?? []).filter((i) => i.retest_status === "fixed" && i.outcome === "confirmed" && i.severity !== "info").map((i) => ({ id: i.id as string, host: i.host as string, check_id: i.check_id as string, retestedAt: i.retested_at as string | null }));
    let returned: Record<string, Returned> | null = {};
    try {
      if (fixed.length > 0) returned = Object.fromEntries(await findReturned(supabaseAdmin, engagement.owner, fixed));
    } catch (err) {
      // The report still opens. Null, so the page can say it doesn't know.
      console.error(`[${ROUTE}] later scans could not be read:`, (err as Error).message);
      returned = null;
    }
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ report, items: known.data.map((i) => ({ ...i, threats: threats.ok ? (threats.data.get(i.id as string) ?? []) : null, screenshots: shots.data(i.host as string, i.check_id as string) })), returned });
  }

  const body = parseBody(ackSchema, req.body, res);
  if (!body) return;
  if (!access.isOwner) return res.status(403).json({ error: "Only the customer can acknowledge their report." });
  if (report.status !== "published") return res.status(409).json({ error: "This report has already been acknowledged." });
  const CHANGED = "This report has been updated since you opened it. Reload the page to read the latest version.";
  if (body.seen_updated_at !== report.updated_at) return res.status(409).json({ error: CHANGED });
  const now = new Date().toISOString();
  let saving = supabaseAdmin
    .from("engagement_reports")
    .update({ status: "acknowledged", acknowledged_at: now, acknowledged_by: access.callerId, updated_at: now })
    .eq("id", report.id)
    .eq("status", "published")
    .is("save_started_at", null);
  if (report.updated_at) saving = saving.eq("updated_at", report.updated_at);
  const { data: saved, error } = await saving.select(REPORT_COLUMNS).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not record your acknowledgement" });
  // Another tab acknowledged (or an admin took it back to draft) in between.
  if (!saved) return res.status(409).json({ error: CHANGED });
  await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: engagement.owner, action: "engagement_report.acknowledged", resourceType: "engagement_report", resourceId: report.id, metadata: { engagement_id: engagement.id } });
  return res.status(200).json({ report: saved });
}
