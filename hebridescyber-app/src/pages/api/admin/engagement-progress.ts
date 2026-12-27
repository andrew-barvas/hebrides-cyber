// /api/admin/engagement-progress — the analyst's side of an engagement under way
// (migration 111).
//   GET  ?engagementId=<id>  → { coverage, findings, activity, defence }, drafts
//        and unshared log entries included
//   POST { engagementId, action, ... }:
//     coverage         { areas: [{ area, status, note? }] } An area whose checklist
//                      is in use can't be done with tests not started.
//     coverage_lists   { lists } web, api and cloud: which lists of areas apply
//     import_findings  the window's scan findings, as drafts
//     import_results   { items } from the analyst's own tool, as drafts. The file is
//                      read in their browser (src/lib/toolImport) and never sent.
//     add_finding      { finding } entered by hand, as a draft
//     edit_finding     { findingId, changes, status?, withdrawnReason? }
//     import_activity  one log entry per completed scan in the window
//     add_activity     { entry } for work done by hand
//     share_activity   { activityIds } shows them to the customer; can't be undone
//     delete_activity  { activityId } while it isn't shared
//
// Admins only. Database writes only: nothing here is sent to a target. Findings
// and log entries must name a system in the engagement's current scope. Once the
// report is published, its coverage and findings are fixed until it goes back to
// draft. Audit metadata carries ids and counts, never hostnames or finding text.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { areaOfTest, checklistProblem } from "@/lib/engagementChecklist";
import { loadChecklist } from "@/lib/engagementChecklistStore";
import { COVERAGE_AREA_IDS, COVERAGE_LISTS, COVERAGE_LIST_IDS, COVERAGE_STATUSES, areaName, fullCoverage, listOf, readLists } from "@/lib/engagementCoverage";
import { summariseDefence } from "@/lib/engagementDefence";
import { alertCustomer } from "@/lib/engagementAlerts";
import { queueFindingConfirmed } from "@/lib/engagementEvents";
import { findingArea, findingCvss, findingFields } from "@/lib/engagementFindingFields";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import {
  LIST_FULL,
  MAX_ENTRIES,
  MAX_IMPORTED,
  canRecordProgress,
  countEntries,
  importScanActivity,
  importScanFindings,
  importToolFindings,
  isIncludedHost,
  loadActivity,
  loadCoverage,
  loadCoverageLists,
  loadLiveFindings,
  loadReportStatus,
  saveCoverage,
  saveCoverageLists,
} from "@/lib/engagementProgress";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { normaliseScopeHost } from "@/lib/exploitability/scope/scopeGuard";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { IMPORT_CHECK_ID } from "@/lib/toolImport/tools";
import { parseBody } from "@/lib/validate";

const newFinding = findingFields.extend({ host: z.string().min(1).max(253) });
const findingChanges = newFinding.omit({ host: true }).partial();

const engagementId = z.string().uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({ engagementId, action: z.literal("coverage"), areas: z.array(z.object({ area: z.enum(COVERAGE_AREA_IDS), status: z.enum(COVERAGE_STATUSES), note: z.string().trim().max(1000).default("") })).min(1).max(COVERAGE_AREA_IDS.length) }),
  z.object({ engagementId, action: z.literal("coverage_lists"), lists: z.array(z.enum(COVERAGE_LIST_IDS)).min(1).max(COVERAGE_LIST_IDS.length) }),
  z.object({ engagementId, action: z.literal("import_findings") }),
  z.object({
    engagementId,
    action: z.literal("import_results"),
    items: z
      .array(newFinding.pick({ host: true, title: true, severity: true }).extend({ checkId: z.string().regex(IMPORT_CHECK_ID), cvssVector: findingCvss, evidence: z.string().max(4000), remediation: z.string().max(6000) }))
      .min(1)
      .max(MAX_IMPORTED),
  }),
  z.object({ engagementId, action: z.literal("add_finding"), finding: newFinding }),
  z.object({ engagementId, action: z.literal("edit_finding"), findingId: z.string().uuid(), changes: findingChanges.optional(), status: z.enum(["draft", "confirmed", "withdrawn"]).optional(), withdrawnReason: z.string().trim().max(500).optional() }),
  z.object({ engagementId, action: z.literal("import_activity") }),
  z.object({
    engagementId,
    action: z.literal("add_activity"),
    entry: z
      .object({
        host: z.string().min(1).max(253),
        description: z.string().trim().min(1).max(300),
        area: findingArea.optional(),
        sourceIp: z.union([z.ipv4(), z.ipv6()]).nullable().optional(),
        startedAt: z.string().datetime(),
        endedAt: z.string().datetime().nullable().optional(),
      })
      .refine((e) => !e.endedAt || Date.parse(e.endedAt) >= Date.parse(e.startedAt), { message: "The end can't be before the start." }),
  }),
  z.object({ engagementId, action: z.literal("share_activity"), activityIds: z.array(z.string().uuid()).min(1).max(500) }),
  z.object({ engagementId, action: z.literal("delete_activity"), activityId: z.string().uuid() }),
]);
type Body = z.infer<typeof bodySchema>;

/** A finding's columns from what the analyst sent; fields left out stay as they are. */
function findingColumns(f: z.infer<typeof findingChanges>): Record<string, unknown> {
  const columns: Record<string, unknown> = {
    title: f.title,
    severity: f.severity,
    area: f.area,
    cvss_vector: f.cvssVector,
    evidence: f.evidence,
    business_impact: f.businessImpact,
    remediation: f.remediation,
  };
  return Object.fromEntries(Object.entries(columns).filter(([, v]) => v !== undefined));
}

/** Coverage and findings are what the report says; the test log isn't. */
const REPORT_ACTIONS: ReadonlySet<Body["action"]> = new Set(["coverage", "coverage_lists", "import_findings", "import_results", "add_finding", "edit_finding"]);

/** 400 findings at their longest is over the usual 1 MB. */
export const config = { api: { bodyParser: { sizeLimit: "5mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const db = supabaseAdmin;

  if (req.method === "GET") {
    const id = req.query.engagementId;
    if (!isUuid(id)) return res.status(400).json({ error: "engagementId must be an engagement id" });
    const [coverage, findings, activity, lists] = await Promise.all([loadCoverage(db, id), loadLiveFindings(db, id, "analyst"), loadActivity(db, id, "analyst"), loadCoverageLists(db, id)]);
    if (!coverage.ok) return res.status(500).json({ error: coverage.error.message });
    if (!findings.ok) return res.status(500).json({ error: findings.error.message });
    if (!activity.ok) return res.status(500).json({ error: activity.error.message });
    if (!lists.ok) return res.status(500).json({ error: lists.error.message });
    await auditEvidenceRead(db, adminId, id, "progress");
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ coverage: coverage.data, lists: lists.data, findings: findings.data, activity: activity.data, defence: summariseDefence(activity.data.filter((a) => a.shared_at)) });
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const written = body.action === "add_finding" ? body.finding : body.action === "edit_finding" ? body.changes : body.action === "add_activity" ? { evidence: body.entry.description } : undefined;
  if (written && holdsSecret(...Object.values(written).filter((v) => typeof v === "string"))) return res.status(400).json({ error: HOLDS_SECRET });
  const loaded = await loadEngagement(db, body.engagementId);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Engagements aren't available yet." });
  const engagement = loaded.data;

  // Test areas stay open after closing: until each is accounted for the report
  // can't be published, and nothing moves an engagement back from closed.
  if (body.action !== "coverage" && body.action !== "coverage_lists" && !canRecordProgress(engagement.state)) {
    return res.status(409).json({ error: engagement.state === "closed" ? "This engagement is closed, so its record can't change." : "Nothing has been tested yet: this can be recorded once the testing window is open.", state: engagement.state });
  }
  if (REPORT_ACTIONS.has(body.action)) {
    const report = await loadReportStatus(db, engagement.id);
    if (!report.ok) return res.status(500).json({ error: report.error.message });
    if (report.data === "published" || report.data === "acknowledged") {
      return res.status(409).json({ error: report.data === "published" ? "The report is published. Take it back to draft before changing what it covers." : "The customer has acknowledged the report, so what it covers can't change." });
    }
  }

  const audit = (action: string, metadata: Record<string, unknown>, ownerId: string | null = engagement.owner) => logAuditEvent(db, { actorId: adminId, ownerId, action, resourceType: "engagement", resourceId: engagement.id, metadata });
  /** The normalised host when it is in scope; otherwise null, once an answer has been sent. */
  const inScope = async (raw: string): Promise<string | null> => {
    const host = normaliseScopeHost(raw);
    const included = host ? await isIncludedHost(db, engagement.id, host) : ({ ok: true, data: false } as const);
    if (!included.ok) {
      res.status(500).json({ error: included.error.message });
      return null;
    }
    if (!host || !included.data) {
      res.status(400).json({ error: "That system isn't in this engagement's scope." });
      return null;
    }
    return host;
  };

  if (body.action === "add_finding" || body.action === "add_activity") {
    const count = await countEntries(db, body.action === "add_finding" ? "engagement_findings" : "engagement_activity", engagement.id);
    if (!count.ok) return res.status(500).json({ error: count.error.message });
    if (count.data >= MAX_ENTRIES) return res.status(409).json({ error: LIST_FULL });
  }

  switch (body.action) {
    case "coverage": {
      const current = await loadCoverage(db, engagement.id);
      if (!current.ok) return res.status(500).json({ error: current.error.message });
      if (body.areas.some((a) => !current.data.some((c) => c.area === a.area))) return res.status(400).json({ error: "That area isn't on this engagement's lists. Reload and try again." });
      const finishing = body.areas.filter((a) => a.status === "done").map((a) => a.area);
      if (finishing.length > 0) {
        const checklist = await loadChecklist(db, engagement.id);
        if (!checklist.ok) return res.status(500).json({ error: checklist.error.message });
        const unfinished = checklistProblem(finishing, checklist.data);
        if (unfinished) return res.status(409).json({ error: unfinished });
      }
      const saved = await saveCoverage(db, engagement.id, adminId, body.areas);
      if (!saved.ok) return res.status(500).json({ error: saved.error.message });
      await audit("engagement_coverage.updated", { areas: body.areas.map((a) => ({ area: a.area, status: a.status })) });
      return res.status(200).json({ ok: true });
    }
    case "coverage_lists": {
      const lists = readLists(body.lists);
      const current = await loadCoverage(db, engagement.id);
      if (!current.ok) return res.status(500).json({ error: current.error.message });
      // Dropping a list would drop what has been recorded in it from the report.
      const used = COVERAGE_LISTS.find((l) => !lists.includes(l.id) && current.data.some((c) => listOf(c.area) === l.id && c.status !== "not_started"));
      if (used) return res.status(409).json({ error: `Progress is already recorded in the ${used.name} list. Set its areas back to "Not started" before removing it.` });
      const checklist = await loadChecklist(db, engagement.id);
      if (!checklist.ok) return res.status(500).json({ error: checklist.error.message });
      const kept = fullCoverage(current.data, lists);
      const lost = current.data.find((c) => !kept.some((k) => k.area === c.area) && checklist.data.some((t) => t.status !== "not_started" && areaOfTest(t.test_id) === c.area));
      if (lost) return res.status(409).json({ error: `Tests already have results under ${areaName(lost.area)}. Set them back to "Not started" before changing the lists.` });
      const saved = await saveCoverageLists(db, engagement.id, lists);
      if (!saved.ok) return isMissingSchemaError(saved.error) ? res.status(503).json({ error: "Other lists aren't available yet (database migration 134 pending)." }) : res.status(500).json({ error: saved.error.message });
      await audit("engagement_coverage.lists_changed", { lists });
      return res.status(200).json({ ok: true });
    }
    case "import_findings":
    case "import_activity": {
      const findings = body.action === "import_findings";
      const done = await (findings ? importScanFindings : importScanActivity)(db, engagement, adminId);
      if (!done.ok) return res.status(500).json({ error: done.error.message });
      await audit(findings ? "engagement_finding.imported" : "engagement_activity.imported", { added: done.data.added });
      return res.status(200).json(done.data);
    }
    case "import_results": {
      const done = await importToolFindings(db, engagement, adminId, body.items);
      // 23514: the source column doesn't allow 'import' yet.
      if (!done.ok) return done.error.code === "23514" ? res.status(503).json({ error: "Bringing in results isn't available yet (database migration 159 pending)." }) : res.status(500).json({ error: done.error.message });
      await audit("engagement_finding.imported", { tool: body.items[0].checkId.split(":")[1], added: done.data.added });
      return res.status(200).json(done.data);
    }
    case "add_finding": {
      const host = await inScope(body.finding.host);
      if (!host) return;
      const { data, error } = await db
        .from("engagement_findings")
        .insert({ ...findingColumns(body.finding), engagement_id: engagement.id, owner: engagement.owner, source: "manual", host, check_id: `manual:${crypto.randomUUID().slice(0, 8)}`, created_by: adminId })
        .select("id")
        .single();
      if (error || !data) return res.status(500).json({ error: error?.message ?? "Could not add the finding" });
      const { id } = data as { id: string };
      await audit("engagement_finding.created", { finding_id: id, severity: body.finding.severity });
      return res.status(201).json({ id });
    }
    case "edit_finding": {
      if (body.status === "withdrawn" && !body.withdrawnReason) return res.status(400).json({ error: "Say why it is being withdrawn: the customer sees the reason." });
      const now = new Date().toISOString();
      const changes: Record<string, unknown> = { ...findingColumns(body.changes ?? {}), updated_at: now };
      if (body.status) {
        changes.status = body.status;
        changes.withdrawn_reason = body.status === "withdrawn" ? body.withdrawnReason : null;
        if (body.status === "confirmed") Object.assign(changes, { confirmed_at: now, confirmed_by: adminId });
      }
      let update = db.from("engagement_findings").update(changes).eq("id", body.findingId).eq("engagement_id", engagement.id);
      // What the customer has already been shown can be withdrawn with a reason, but never quietly disappear.
      if (body.status === "draft") update = update.eq("status", "draft");
      if (body.status === "withdrawn") update = update.eq("status", "confirmed");
      const { data, error } = await update.select("id, severity, status, evidence_sha256").maybeSingle();
      if (error) return res.status(500).json({ error: error.message });
      if (!data) return res.status(409).json({ error: "That finding has changed or can't make that move. Only a confirmed finding can be withdrawn, and a confirmed one can't go back to draft." });
      const verb = body.status === "confirmed" ? "confirmed" : body.status === "withdrawn" ? "withdrawn" : "updated";
      await audit(`engagement_finding.${verb}`, { finding_id: body.findingId, severity: (data as { severity: string }).severity, ...(body.changes?.evidence !== undefined ? { evidence_sha256: (data as { evidence_sha256?: string | null }).evidence_sha256 ?? null } : {}) }, (data as { status: string }).status === "draft" ? null : engagement.owner); // A draft stays out of the customer's own log.
      // Also when one already confirmed turns out to be critical. The alert goes once per finding.
      const { severity, status } = data as { severity: string; status: string };
      if (status === "confirmed" && severity === "critical") await alertCustomer(db, engagement, "critical_finding", body.findingId);
      if (body.status === "confirmed") await queueFindingConfirmed(db, engagement, body.findingId, severity);
      return res.status(200).json({ ok: true });
    }
    case "add_activity": {
      const host = await inScope(body.entry.host);
      if (!host) return;
      const { data, error } = await db
        .from("engagement_activity")
        .insert({
          engagement_id: engagement.id,
          owner: engagement.owner,
          kind: "manual",
          host,
          description: body.entry.description,
          area: body.entry.area ?? null,
          source_ip: body.entry.sourceIp ?? null,
          started_at: body.entry.startedAt,
          ended_at: body.entry.endedAt ?? null,
          created_by: adminId,
        })
        .select("id")
        .single();
      if (error || !data) return res.status(500).json({ error: error?.message ?? "Could not add the entry" });
      const { id } = data as { id: string };
      await audit("engagement_activity.created", { activity_id: id });
      return res.status(201).json({ id });
    }
    case "share_activity": {
      const { data, error } = await db.from("engagement_activity").update({ shared_at: new Date().toISOString() }).eq("engagement_id", engagement.id).in("id", body.activityIds).is("shared_at", null).select("id");
      if (error) return res.status(500).json({ error: error.message });
      await audit("engagement_activity.shared", { count: data?.length ?? 0 });
      return res.status(200).json({ shared: data?.length ?? 0 });
    }
    case "delete_activity": {
      const { data, error } = await db.from("engagement_activity").delete().eq("engagement_id", engagement.id).eq("id", body.activityId).is("shared_at", null).select("id");
      if (error) return res.status(500).json({ error: error.message });
      if (!data?.length) return res.status(409).json({ error: "Only an entry the customer hasn't been shown can be deleted." });
      await audit("engagement_activity.deleted", { activity_id: body.activityId });
      return res.status(200).json({ ok: true });
    }
  }
}
