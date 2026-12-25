// /api/admin/lookout/reports/<id> — read and edit one report (migration 075).
//   GET   → { report, items, sign_off }
//   PATCH { summary?, items?: [{ id, included?, priority?, analyst_note?,
//           business_impact?, fix_owner? }], status?: "published" | "draft", seen_updated_at? }
// A published report can go back to draft (to correct it) until the customer
// has acknowledged it; after that it is frozen. Each publication, and each change
// to a published report, keeps an exact copy (lookoutReportVersions.ts): a report
// that can't be kept isn't published. A second person can be required to publish
// it (reportSignOff.ts), who sends the updated_at they read. Admins only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { parseBody } from "@/lib/validate";
import { keepLookoutVersion } from "@/lib/lookoutReportVersions";
import { canTransition, FIX_OWNERS, type ReportStatus } from "@/lib/lookoutReports";
import { isSecondPerson, secondReviewerRequired, signOffProblem, signOffState } from "@/lib/reportSignOff";

const itemSchema = z.object({
  id: z.string().uuid(),
  included: z.boolean().optional(),
  priority: z.number().int().min(1).max(1000).optional(),
  analyst_note: z.string().max(5000).optional(),
  business_impact: z.string().max(2000).optional(),
  fix_owner: z.enum(FIX_OWNERS).optional(),
});
const patchSchema = z.object({
  summary: z.string().max(20000).optional(),
  items: z.array(itemSchema).max(200).optional(),
  status: z.enum(["published", "draft"]).optional(),
  seen_updated_at: z.string().max(40).optional(),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const id = String(req.query.id ?? "");

  const { data: report, error } = await supabaseAdmin.from("lookout_reports").select("*").eq("id", id).maybeSingle();
  if (error) return res.status(500).json({ error: error.message });
  if (!report) return res.status(404).json({ error: "Report not found" });
  const row = report as { status: ReportStatus; customer: string; updated_at?: string | null; last_edited_by?: string | null };
  const current = row.status;

  if (req.method === "GET") {
    const { data: items, error: itemsError } = await supabaseAdmin.from("lookout_report_items").select("*").eq("report_id", id).order("priority", { ascending: true });
    if (itemsError) return res.status(500).json({ error: itemsError.message });
    return res.status(200).json({ report, items: items ?? [], sign_off: signOffState(row, adminId) });
  }

  if (req.method === "PATCH") {
    const body = parseBody(patchSchema, req.body, res);
    if (!body) return;
    if (current === "acknowledged") return res.status(409).json({ error: "The customer has acknowledged this report, so it can't be changed. Start a new one." });
    const moving = body.status !== undefined && body.status !== current;
    if (moving && !canTransition(current, body.status!, "admin")) return res.status(409).json({ error: `A ${current} report can't move to ${body.status}.` });
    const editing = body.summary !== undefined || (body.items ?? []).some((i) => Object.keys(i).length > 1);
    const unsigned = signOffProblem({ required: secondReviewerRequired(), report: row, adminId, moving, status: body.status, current, editing, seen: body.seen_updated_at });
    if (unsigned) return res.status(409).json({ error: unsigned });

    // The report row first, and only if it is still as read above: a customer
    // confirming meanwhile freezes it, and this must not undo that.
    const update: Record<string, unknown> = { updated_at: new Date().toISOString() };
    if (body.summary !== undefined) update.summary = body.summary;
    if (editing) update.last_edited_by = adminId;
    if (moving) {
      update.status = body.status;
      update.published_at = body.status === "published" ? new Date().toISOString() : null;
    }
    let saving = supabaseAdmin.from("lookout_reports").update(update).eq("id", id).eq("status", current);
    if (moving && row.updated_at) saving = saving.eq("updated_at", row.updated_at);
    const { data: saved, error: saveError } = await saving.select("*").maybeSingle();
    if (saveError) return res.status(500).json({ error: saveError.message });
    if (!saved) return res.status(409).json({ error: "The report changed while you were editing it (the customer may have confirmed they've read it). Reload and try again." });
    for (const item of body.items ?? []) {
      const { id: itemId, ...changes } = item;
      if (Object.keys(changes).length === 0) continue;
      const { error: itemError } = await supabaseAdmin.from("lookout_report_items").update(changes).eq("id", itemId).eq("report_id", id);
      if (itemError) return res.status(500).json({ error: itemError.message });
    }

    // Kept before anyone is told: the customer reads this copy from now on.
    const publishing = moving && body.status === "published";
    let kept: { version: number; sha256: string } | null = null;
    if (publishing || (current === "published" && !moving && editing)) {
      const copy = await keepLookoutVersion(supabaseAdmin, id, adminId, { onlyIfChanged: !publishing });
      if (!copy.ok) {
        if (!publishing) return res.status(500).json({ error: `Your changes were saved, but the customer still sees the earlier version, because no copy of the corrected report was kept (${copy.error.message}). Save again to keep one.` });
        const undone = await supabaseAdmin.from("lookout_reports").update({ status: "draft", published_at: null }).eq("id", id).eq("status", "published");
        return res.status(500).json({ error: undone.error ? `The report is published but no copy was kept (${copy.error.message}). Take it back to draft and publish it again.` : `The report wasn't published, because a copy of it couldn't be kept (${copy.error.message}). It is still a draft.` });
      }
      kept = copy.data;
    }
    const customer = row.customer;
    if (moving) {
      const secondPerson = publishing ? { second_person: !editing && isSecondPerson(row, adminId) } : {};
      await logAuditEvent(supabaseAdmin, { actorId: adminId, action: publishing ? "lookout_report.published" : "lookout_report.unpublished", resourceType: "lookout_report", resourceId: id, metadata: { customer, ...secondPerson, ...(kept ?? {}) } });
    } else if (kept) {
      await logAuditEvent(supabaseAdmin, { actorId: adminId, action: "lookout_report.edited", resourceType: "lookout_report", resourceId: id, metadata: { customer, ...kept } });
    }
    return res.status(200).json({ report: saved });
  }

  res.setHeader("Allow", "GET, PATCH");
  return res.status(405).json({ error: "Method not allowed" });
}
