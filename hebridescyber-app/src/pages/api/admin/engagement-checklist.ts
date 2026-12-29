// /api/admin/engagement-checklist — the tests under each area of an engagement
// (migration 168, src/lib/engagementChecklist.ts).
//   GET  ?engagementId=<id> → { tests } every test given a result, with the note,
//        who set it and when
//   POST { engagementId, tests: [{ id, status, reason?, note? }] } sets one or
//        several. A note left out stays as it is. "Doesn't apply" and "not
//        tested" need a reason; the customer sees the second one.
//
// Admins only, under the same rules as the areas (engagement-progress.ts): open in
// any state, but fixed while the report is published. An area marked done can't
// be left with tests not started. Audit metadata carries ids and results, never
// the words written.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { CHECKLIST, TEST_STATUSES, checklistProblem, needsReason } from "@/lib/engagementChecklist";
import { loadChecklist, saveChecklist } from "@/lib/engagementChecklistStore";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { REPORT_BUSY, isReportBusy, loadCoverage, loadReportStatus, type Loaded } from "@/lib/engagementProgress";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const AREA_OF = new Map<string, string>(CHECKLIST.map((t) => [t.id, t.area]));

const bodySchema = z.object({
  engagementId: z.string().uuid(),
  tests: z
    .array(
      z
        .object({
          id: z.string().refine((id) => AREA_OF.has(id), "That test isn't on our list. Reload and try again."),
          status: z.enum(TEST_STATUSES),
          reason: z.string().trim().max(500).default(""),
          note: z.string().trim().max(1000).optional(),
        })
        .refine((t) => !needsReason(t.status) || t.reason !== "", "Say why this test is being left out."),
    )
    .min(1)
    .max(CHECKLIST.length)
    .refine((tests) => new Set(tests.map((t) => t.id)).size === tests.length, "Each test can be set only once at a time."),
});

/** Emails for display. A name that can't be read is left out: the results still matter. */
async function people(ids: Array<string | null>): Promise<Loaded<Map<string, string | null>>> {
  const wanted = [...new Set(ids.filter((i): i is string => i !== null))];
  if (wanted.length === 0) return { ok: true, data: new Map() };
  const { data, error } = await supabaseAdmin.from("users").select("id, email").in("id", wanted);
  if (error) return { ok: false, error };
  return { ok: true, data: new Map(((data ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email])) };
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const db = supabaseAdmin;

  if (req.method === "GET") {
    const id = req.query.engagementId;
    if (!isUuid(id)) return res.status(400).json({ error: "engagementId must be an engagement id" });
    const tests = await loadChecklist(db, id);
    if (!tests.ok) return res.status(500).json({ error: tests.error.message });
    const names = await people(tests.data.map((t) => t.updated_by));
    if (!names.ok) return res.status(500).json({ error: names.error.message });
    await auditEvidenceRead(db, adminId, id, "checklist");
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ tests: tests.data.map((t) => ({ ...t, updated_by: t.updated_by ? (names.data.get(t.updated_by) ?? null) : null })) });
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (holdsSecret(...body.tests.flatMap((t) => [t.reason, t.note]))) return res.status(400).json({ error: HOLDS_SECRET });
  const loaded = await loadEngagement(db, body.engagementId);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Engagements aren't available yet." });
  const engagement = loaded.data;

  const [report, coverage, current] = await Promise.all([loadReportStatus(db, engagement.id), loadCoverage(db, engagement.id), loadChecklist(db, engagement.id)]);
  if (!report.ok) return res.status(500).json({ error: report.error.message });
  if (!coverage.ok) return res.status(500).json({ error: coverage.error.message });
  if (!current.ok) return res.status(500).json({ error: current.error.message });
  if (report.data === "published" || report.data === "acknowledged") {
    return res.status(409).json({ error: report.data === "published" ? "The report is published. Take it back to draft before changing what it covers." : "The customer has acknowledged the report, so what it covers can't change." });
  }

  const areas = new Set(body.tests.map((t) => AREA_OF.get(t.id)!));
  if ([...areas].some((a) => !coverage.data.some((c) => c.area === a))) return res.status(400).json({ error: "That test isn't on this engagement's lists. Reload and try again." });

  const before = new Map(current.data.map((r) => [r.test_id, r]));
  const rows = body.tests.map((t) => ({ test_id: t.id, status: t.status, reason: needsReason(t.status) ? t.reason : "", note: t.note ?? before.get(t.id)?.note ?? "" }));
  const after = [...current.data.filter((r) => !body.tests.some((t) => t.id === r.test_id)), ...rows];
  const done = coverage.data.filter((c) => c.status === "done" && areas.has(c.area)).map((c) => c.area);
  const problem = checklistProblem(done, after);
  if (problem) return res.status(409).json({ error: `${problem} Or set the area back to "In progress" while you work through it.` });

  const saved = await saveChecklist(db, engagement.id, adminId, rows);
  if (!saved.ok && isReportBusy(saved.error)) return res.status(409).json({ error: REPORT_BUSY });
  if (!saved.ok) return isMissingSchemaError(saved.error) ? res.status(503).json({ error: "Checklists aren't available yet (database migration 168 pending)." }) : res.status(500).json({ error: saved.error.message });
  await logAuditEvent(db, { actorId: adminId, ownerId: engagement.owner, action: "engagement_checklist.updated", resourceType: "engagement", resourceId: engagement.id, metadata: { tests: rows.map((r) => ({ test: r.test_id, status: r.status })) } });
  return res.status(200).json({ ok: true });
}
