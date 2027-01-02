// /api/admin/engagement-screenshots — pictures as evidence on a finding (migration 164).
//   GET  ?engagementId=<id>&screenshot=<id> → the JPEG, on the record
//   POST { engagementId, action: "add", findingId, caption, dataUrl, covered: true } → 201 { id }
//        `covered`: a person looked, and no password or personal detail shows.
//   POST { engagementId, action: "remove", screenshotId }
//
// Admins only. Follows the finding's own rules: nothing changes once the report
// is published. One on a draft goes without trace; one the customer could see
// leaves its place and fingerprint. Audit metadata carries ids, never captions.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { isCredentialEncryptionConfigured } from "@/lib/credentialEncryption";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { REPORT_BUSY, isReportBusy, whyNotRecordable, whyReportFixed } from "@/lib/engagementProgress";
import { failFor, requireEngagementStaff } from "@/lib/engagementStaff";
import { addScreenshot, deleteScreenshots, openScreenshot, readJpeg, sendScreenshot } from "@/lib/engagementScreenshots";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { MAX_CAPTION } from "@/lib/screenshotRules";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const engagementId = z.string().uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    engagementId,
    action: z.literal("add"),
    findingId: z.string().uuid(),
    caption: z.string().trim().min(1, "Say what the screenshot shows.").max(MAX_CAPTION),
    dataUrl: z.string().regex(/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/, "That isn't a picture this page prepared. Choose it again."),
    covered: z.literal(true, "Check that no password or personal detail shows first."),
  }),
  z.object({ engagementId, action: z.literal("remove"), screenshotId: z.string().uuid() }),
]);
const NOT_READY = "Screenshots aren't available yet (database migration 164 pending).";

/** 1 MB of picture is 1.4 MB as text. */
/** For a tester: what the customer can see changes only through an admin. */
const NOT_A_DRAFT = "That finding isn't a draft any more, so only an admin can change its screenshots.";

export const config = { api: { bodyParser: { sizeLimit: "2mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const staff = await requireEngagementStaff(req, "engagement-screenshots");
  if (!staff) return res.status(403).json({ error: "You can't do that on this engagement." });
  const { id: staffId, tester } = staff;
  const fail = failFor(res, "admin/engagement-screenshots", tester);
  const db = supabaseAdmin;
  const failed = (error: { code?: string; message: string }) => isReportBusy(error) ? res.status(409).json({ error: REPORT_BUSY }) : isMissingSchemaError(error) ? res.status(503).json({ error: NOT_READY }) : fail(error);

  if (req.method === "GET") {
    const { engagementId: id, screenshot } = req.query;
    if (!isUuid(id) || !isUuid(screenshot)) return res.status(400).json({ error: "engagementId and screenshot must be ids" });
    // First, so it is on the record even if what follows fails.
    await auditEvidenceRead(db, staffId, id, "screenshot");
    const opened = await openScreenshot(db, id, screenshot, "analyst");
    if (!opened.ok) return failed(opened.error);
    if (!opened.data) return res.status(404).json({ error: "That screenshot isn't there any more." });
    return sendScreenshot(res, opened.data);
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const loaded = await loadEngagement(db, body.engagementId);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (loaded.status !== "ok") return res.status(500).json({ error: "Could not load the engagement." });
  const engagement = loaded.data;
  const closed = whyNotRecordable(engagement.state);
  if (closed) return res.status(409).json({ error: closed });
  const fixed = await whyReportFixed(db, engagement.id);
  if (!fixed.ok) return failed(fixed.error);
  if (fixed.data) return res.status(409).json({ error: fixed.data });

  const findingOf = async (findingId: string) => {
    const { data, error } = await db.from("engagement_findings").select("status").eq("id", findingId).eq("engagement_id", engagement.id).maybeSingle();
    return { error, status: (data as { status: string } | null)?.status ?? null };
  };
  /** Marks a draft as changed, so an admin can't confirm the copy they opened before. False when it is no longer a draft. */
  const touchDraft = async (findingId: string): Promise<boolean> => {
    const { data, error } = await db.from("engagement_findings").update({ updated_at: new Date().toISOString() }).eq("id", findingId).eq("engagement_id", engagement.id).eq("status", "draft").select("id");
    return !error && Boolean(data?.length);
  };
  const audit = (action: string, metadata: Record<string, unknown>, status: string | null) =>
    // On a draft it stays out of the customer's own log, as the draft does.
    logAuditEvent(db, { actorId: staffId, ownerId: status === "draft" || status === "ruled_out" ? null : engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });

  if (body.action === "add") {
    if (!isCredentialEncryptionConfigured()) return res.status(503).json({ error: "Screenshots can't be stored until CREDENTIALS_ENC_KEY is set." });
    if (holdsSecret(body.caption)) return res.status(400).json({ error: HOLDS_SECRET });
    const read = readJpeg(Buffer.from(body.dataUrl.slice(body.dataUrl.indexOf(",") + 1), "base64"));
    if (!read.ok) return res.status(400).json({ error: read.error });
    const finding = await findingOf(body.findingId);
    if (finding.error) return failed(finding.error);
    if (!finding.status) return res.status(404).json({ error: "That finding isn't on this engagement." });
    if (finding.status === "withdrawn") return res.status(409).json({ error: "That finding is withdrawn. Confirm it again before adding a screenshot." });
    if (finding.status === "ruled_out") return res.status(409).json({ error: "That finding is ruled out. Reopen it before adding a screenshot." });
    if (tester && finding.status !== "draft") return res.status(403).json({ error: NOT_A_DRAFT });
    const added = await addScreenshot(db, { engagementId: engagement.id, findingId: body.findingId, owner: engagement.owner, callerId: staffId, caption: body.caption, picture: read.picture });
    if (!added.ok) return failed(added.error);
    if (added.data.full !== null) return res.status(409).json({ error: added.data.full });
    if (tester && !(await touchDraft(body.findingId))) {
      // An admin confirmed the finding while this was being stored, without seeing the picture.
      const undone = await deleteScreenshots(db, engagement.id, { id: added.data.id });
      if (undone.ok) await db.from("engagement_screenshots").delete().eq("id", added.data.id).eq("engagement_id", engagement.id);
      else console.error(`[engagement-screenshots] ${added.data.id} should have been taken back:`, undone.error.message);
      return res.status(409).json({ error: NOT_A_DRAFT });
    }
    await audit("engagement_screenshot.added", { finding_id: body.findingId, screenshot_id: added.data.id, sha256: read.picture.sha256 }, finding.status);
    return res.status(201).json({ id: added.data.id });
  }

  const { data: shot, error } = await db.from("engagement_screenshots").select("finding_id").eq("id", body.screenshotId).eq("engagement_id", engagement.id).is("deleted_at", null).maybeSingle();
  if (error) return failed(error);
  if (!shot) return res.status(404).json({ error: "That screenshot has already been removed." });
  const { finding_id } = shot as { finding_id: string };
  const finding = await findingOf(finding_id);
  if (finding.error) return failed(finding.error);
  if (tester && !(await touchDraft(finding_id))) return res.status(403).json({ error: NOT_A_DRAFT });
  // The report shows it, so this is a change to the report. Adding one is recorded by the table itself (migration 176).
  const noted = await db.rpc("note_coverage_editor", { p_engagement_id: engagement.id, p_by: staffId });
  if (noted.error) return failed(noted.error);
  const removed = await deleteScreenshots(db, engagement.id, { id: body.screenshotId });
  if (!removed.ok) return failed(removed.error);
  // The customer never saw a draft or one that was ruled out, so there is nothing to account for.
  if (finding.status === "draft" || finding.status === "ruled_out") {
    const gone = await db.from("engagement_screenshots").delete().eq("id", body.screenshotId).eq("engagement_id", engagement.id);
    if (gone.error) return failed(gone.error);
  }
  await audit("engagement_screenshot.removed", { finding_id, screenshot_id: body.screenshotId }, finding.status);
  return res.status(200).json({ ok: true });
}
