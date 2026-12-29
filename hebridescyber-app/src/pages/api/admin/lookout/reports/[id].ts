// /api/admin/lookout/reports/<id> — read and edit one report (migration 075).
//   GET   → { report, items, sign_off, contacts }: contacts is who the customer asked
//           us to contact (lookoutContacts.ts), or null when that couldn't be read
//   PATCH { summary?, items?: [{ id, included?, priority?, analyst_note?,
//           business_impact?, fix_owner? }], status?: "published" | "draft", seen_updated_at? }
// A published report can go back to draft (to correct it) until the customer
// has acknowledged it; after that it is frozen. Each publication, and each change
// to a published report, keeps an exact copy (lookoutReportVersions.ts): a report
// that can't be kept isn't published. A second person can be required to publish
// it (reportSignOff.ts), who sends the updated_at they read. Publishing emails the
// customer that it is ready (lookoutReportNotice.ts) and says how that went in
// `notice`. Admins only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { parseBody } from "@/lib/validate";
import { keepLookoutVersion } from "@/lib/lookoutReportVersions";
import { LOOKOUT_CONTACT_COLUMNS, sortContacts, type LookoutContact } from "@/lib/lookoutContacts";
import { sendReportNotices } from "@/lib/lookoutReportNotice";
import { canTransition, FIX_OWNERS, type ReportStatus } from "@/lib/lookoutReports";
import { BEING_SAVED, endSave, isBeingSaved, startSave } from "@/lib/reportSave";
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
  const row = report as { status: ReportStatus; customer: string; updated_at?: string | null; last_edited_by?: string | null; save_started_at?: string | null };
  const current = row.status;

  if (req.method === "GET") {
    const { data: items, error: itemsError } = await supabaseAdmin.from("lookout_report_items").select("*").eq("report_id", id).order("priority", { ascending: true });
    if (itemsError) return res.status(500).json({ error: itemsError.message });
    // The report can still be written without the contacts, so a failed read is shown, not fatal.
    const listed = await supabaseAdmin.from("lookout_contacts").select(LOOKOUT_CONTACT_COLUMNS).eq("owner", row.customer);
    if (listed.error) console.error("[admin/lookout/reports] contacts:", listed.error.message);
    const contacts = listed.error ? null : sortContacts((listed.data ?? []) as LookoutContact[]);
    return res.status(200).json({ report, items: items ?? [], sign_off: signOffState(row, adminId), contacts });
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

    // Held from here to endSave, and only if it is still as read above: a customer
    // confirming meanwhile freezes it, and this must not undo that.
    if (isBeingSaved(row)) return res.status(409).json({ error: BEING_SAVED });
    const held = await startSave(supabaseAdmin, "lookout_reports", id, row, { ...(body.summary !== undefined ? { summary: body.summary } : {}), ...(editing ? { last_edited_by: adminId } : {}) });
    if (!held.ok) return res.status(500).json({ error: held.error.message });
    const token = held.data;
    if (!token) return res.status(409).json({ error: "The report changed while you were editing it (the customer may have confirmed they've read it). Reload and try again." });
    const stop = async (error: string) => {
      await endSave(supabaseAdmin, "lookout_reports", id, token);
      return res.status(500).json({ error });
    };
    for (const item of body.items ?? []) {
      const { id: itemId, ...changes } = item;
      if (Object.keys(changes).length === 0) continue;
      const { error: itemError } = await supabaseAdmin.from("lookout_report_items").update(changes).eq("id", itemId).eq("report_id", id);
      if (itemError) return stop(itemError.message);
    }

    // Kept before it is published: the customer reads this copy from then on.
    const publishing = moving && body.status === "published";
    let kept: { version: number; sha256: string } | null = null;
    if (publishing || (current === "published" && !moving && editing)) {
      const copy = await keepLookoutVersion(supabaseAdmin, id, adminId, { onlyIfChanged: !publishing });
      if (!copy.ok) return stop(publishing ? `The report wasn't published, because a copy of it couldn't be kept (${copy.error.message}). It is still a draft.` : `Your changes were saved, but the customer still sees the earlier version, because no copy of the corrected report was kept (${copy.error.message}). Save again to keep one.`);
      kept = copy.data;
    }
    const done = await endSave(supabaseAdmin, "lookout_reports", id, token, moving ? { status: body.status, published_at: publishing ? new Date().toISOString() : null } : {});
    if (!done.ok) return res.status(500).json({ error: done.error.message });
    const saved = done.data;
    const customer = row.customer;
    if (moving) {
      const secondPerson = publishing ? { second_person: !editing && isSecondPerson(row, adminId) } : {};
      await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: customer, action: publishing ? "lookout_report.published" : "lookout_report.unpublished", resourceType: "lookout_report", resourceId: id, metadata: { customer, ...secondPerson, ...(kept ?? {}) } });
    } else if (kept) {
      await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: customer, action: "lookout_report.edited", resourceType: "lookout_report", resourceId: id, metadata: { customer, ...kept } });
    }
    const notice = publishing ? await sendReportNotices(supabaseAdmin, { id, customer }) : undefined;
    return res.status(200).json({ report: saved, ...(notice ? { notice } : {}) });
  }

  res.setHeader("Allow", "GET, PATCH");
  return res.status(405).json({ error: "Method not allowed" });
}
