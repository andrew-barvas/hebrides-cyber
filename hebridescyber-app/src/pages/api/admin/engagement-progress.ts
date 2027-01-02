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
//     edit_finding     { findingId, changes, status?, withdrawnReason?, seen? } seen is the
//                      updated_at of the copy on screen, checked when confirming
//     rule_out_finding { findingId, reason, note, seen } → { stage } "done" when it is
//                      ruled out, "suggested" when a tester asked, or "waiting" when a
//                      high or critical one needs a second admin (EXPLOIT_SECOND_APPROVER)
//     agree_rule_out   { findingId, seen } that second admin. Never the first.
//     reopen_finding   { findingId } back to a draft with no answer
//     import_activity  one log entry per completed scan in the window
//     add_activity     { entry } for work done by hand
//     share_activity   { activityIds } shows them to the customer; can't be undone
//     delete_activity  { activityId } while it isn't shared
//
// Admins, and testers assigned to the engagement for the actions engagementStaff.ts
// lists. A tester changes drafts only, and deletes only their own log entries: what
// the customer sees of a finding goes through an admin.
// Database writes only: nothing here is sent to a target. Findings
// and log entries must name a system in the engagement's current scope. Once the
// report is published, its coverage and findings are fixed until it goes back to
// draft. Audit metadata carries ids and counts, never hostnames or finding text.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { areaOfTest, checklistProblem } from "@/lib/engagementChecklist";
import { loadChecklist } from "@/lib/engagementChecklistStore";
import { COVERAGE_AREA_IDS, COVERAGE_LISTS, COVERAGE_LIST_IDS, COVERAGE_STATUSES, areaName, fullCoverage, listOf, readLists } from "@/lib/engagementCoverage";
import { summariseDefence } from "@/lib/engagementDefence";
import { alertCustomer } from "@/lib/engagementAlerts";
import { queueFindingConfirmed } from "@/lib/engagementEvents";
import { followTestTicketsNow } from "@/lib/engagementTickets";
import { findingArea, findingCvss, findingFields } from "@/lib/engagementFindingFields";
import { auditEvidenceRead, secondApproverRequired } from "@/lib/engagementHandling";
import { failFor, requireEngagementStaff } from "@/lib/engagementStaff";
import {
  LIST_FULL,
  MAX_ENTRIES,
  MAX_IMPORTED,
  REPORT_BUSY,
  countEntries,
  importScanActivity,
  importScanFindings,
  importToolFindings,
  isReportBusy,
  loadActivity,
  loadCoverage,
  loadCoverageLists,
  loadLiveFindings,
  saveCoverage,
  saveCoverageLists,
  whyNotRecordable,
  whyReportFixed,
  wasInScope,
  type LiveFinding,
} from "@/lib/engagementProgress";
import { loadScreenshots } from "@/lib/engagementScreenshots";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { normaliseScopeHost } from "@/lib/exploitability/scope/scopeGuard";
import { RULE_OUT_REASONS, needsSecondLook, ruleOutStage, type RuleOutShown } from "@/lib/ruleOut";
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
  z.object({ engagementId, action: z.literal("edit_finding"), findingId: z.string().uuid(), changes: findingChanges.optional(), status: z.enum(["draft", "confirmed", "withdrawn"]).optional(), withdrawnReason: z.string().trim().max(500).optional(), seen: z.string().max(40).optional() }),
  z.object({ engagementId, action: z.literal("rule_out_finding"), findingId: z.string().uuid(), reason: z.enum(RULE_OUT_REASONS), note: z.string().trim().min(1).max(1000), seen: z.string().max(40) }),
  z.object({ engagementId, action: z.literal("agree_rule_out"), findingId: z.string().uuid(), seen: z.string().max(40) }),
  z.object({ engagementId, action: z.literal("reopen_finding"), findingId: z.string().uuid() }),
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
    cve_ids: f.cves && [...new Set(f.cves)],
    evidence: f.evidence,
    business_impact: f.businessImpact,
    remediation: f.remediation,
  };
  return Object.fromEntries(Object.entries(columns).filter(([, v]) => v !== undefined));
}

const NO_ANSWER = { rule_out_reason: null, rule_out_note: "", rule_out_suggested_by: null, rule_out_by: null, rule_out_at: null, rule_out_agreed_by: null };
const RULED_OUT_CHANGED = "That finding has changed since you opened it, or it isn't a draft any more. Reload and check it.";

/** What the page shows of an answer, in place of who by id. A tester isn't told which admin decided. */
function showRuleOut(f: LiveFinding, staffId: string, names: ReadonlyMap<string, string> | null): RuleOutShown | null {
  const stage = ruleOutStage(f);
  if (!stage || !f.rule_out_reason) return null;
  const name = (id: string | null | undefined) => (id && names ? (names.get(id) ?? "an unknown account") : null);
  return { stage, reason: f.rule_out_reason, note: f.rule_out_note ?? "", at: f.rule_out_at ?? null, mine: f.rule_out_by === staffId, suggestedBy: name(f.rule_out_suggested_by), by: name(f.rule_out_by), agreedBy: name(f.rule_out_agreed_by) };
}

/** Every piece of writing in the request that is stored readable. Imported results have theirs hidden instead. */
function writtenText(body: Body): string[] {
  const strings = (o: object | undefined) => Object.values(o ?? {}).filter((v): v is string => typeof v === "string");
  if (body.action === "add_finding") return strings(body.finding);
  if (body.action === "edit_finding") return [...strings(body.changes), body.withdrawnReason ?? ""];
  if (body.action === "rule_out_finding") return [body.note];
  if (body.action === "add_activity") return [body.entry.description];
  return body.action === "coverage" ? body.areas.map((a) => a.note) : [];
}

/** Coverage and findings are what the report says; the test log isn't. */
const REPORT_ACTIONS: ReadonlySet<Body["action"]> = new Set(["coverage", "coverage_lists", "import_findings", "import_results", "add_finding", "edit_finding", "rule_out_finding", "agree_rule_out", "reopen_finding"]);

/** 400 findings at their longest is over the usual 1 MB. */
export const config = { api: { bodyParser: { sizeLimit: "5mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const staff = await requireEngagementStaff(req, "engagement-progress");
  if (!staff) return res.status(403).json({ error: "You can't do that on this engagement." });
  const { id: staffId, tester } = staff;
  const fail = failFor(res, "admin/engagement-progress", tester);
  const db = supabaseAdmin;

  if (req.method === "GET") {
    const id = req.query.engagementId;
    if (!isUuid(id)) return res.status(400).json({ error: "engagementId must be an engagement id" });
    const [coverage, findings, activity, lists, shots] = await Promise.all([loadCoverage(db, id), loadLiveFindings(db, id, "analyst"), loadActivity(db, id, "analyst"), loadCoverageLists(db, id), loadScreenshots(db, id)]);
    if (!coverage.ok) return fail(coverage.error);
    if (!findings.ok) return fail(findings.error);
    if (!activity.ok) return fail(activity.error);
    if (!lists.ok) return fail(lists.error);
    if (!shots.ok) return fail(shots.error);
    const own = tester ? await db.from("engagement_activity").select("id").eq("engagement_id", id).eq("created_by", staffId) : null;
    if (own?.error) return fail(own.error);
    const mine = new Set(((own?.data ?? []) as Array<{ id: string }>).map((a) => a.id));
    let names: Map<string, string> | null = null;
    const deciders = [...new Set(findings.data.flatMap((f) => [f.rule_out_suggested_by, f.rule_out_by, f.rule_out_agreed_by]).filter((u): u is string => Boolean(u)))];
    if (!tester && deciders.length > 0) {
      // A name that can't be read is shown as unknown; the decision itself still shows.
      const { data, error } = await db.from("users").select("id, email").in("id", deciders);
      if (error) console.error("[engagement-progress] who ruled findings out could not be read:", error.message);
      names = new Map(((data ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email ?? u.id]));
    }
    const twoPeople = secondApproverRequired();
    const listed = findings.data.map((f) => {
      const { rule_out_reason: _r, rule_out_note: _n, rule_out_suggested_by: _s, rule_out_by: _b, rule_out_at: _a, rule_out_agreed_by: _g, worst_severity: _w, ...shown } = f;
      return { ...shown, rule_out: showRuleOut(f, staffId, names), two_people: needsSecondLook(f, twoPeople), screenshots: shots.data.get(f.id) ?? [] };
    });
    await auditEvidenceRead(db, staffId, id, "progress");
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ coverage: coverage.data, lists: lists.data, findings: listed, activity: tester ? activity.data.map((a) => ({ ...a, mine: mine.has(a.id) })) : activity.data, defence: summariseDefence(activity.data.filter((a) => a.shared_at)) });
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (holdsSecret(...writtenText(body))) return res.status(400).json({ error: HOLDS_SECRET });
  const loaded = await loadEngagement(db, body.engagementId);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (loaded.status !== "ok") return fail(loaded.status === "error" ? loaded.error : null, loaded.status === "error" ? "Could not load the engagement" : "Engagements aren't available yet.");
  const engagement = loaded.data;

  // Test areas stay open after closing: until each is accounted for the report
  // can't be published, and nothing moves an engagement back from closed.
  const closed = body.action !== "coverage" && body.action !== "coverage_lists" ? whyNotRecordable(engagement.state) : null;
  if (closed) return res.status(409).json({ error: closed, state: engagement.state });
  if (REPORT_ACTIONS.has(body.action)) {
    const fixed = await whyReportFixed(db, engagement.id);
    if (!fixed.ok) return fail(fixed.error);
    if (fixed.data) return res.status(409).json({ error: fixed.data });
  }

  const audit = (action: string, metadata: Record<string, unknown>, ownerId: string | null = engagement.owner) => logAuditEvent(db, { actorId: staffId, ownerId, action, resourceType: "engagement", resourceId: engagement.id, metadata });
  /** The normalised host when it is in scope; otherwise null, once an answer has been sent. */
  const inScope = async (raw: string): Promise<string | null> => {
    const host = normaliseScopeHost(raw);
    const included = host ? await wasInScope(db, engagement.id, host) : ({ ok: true, data: false } as const);
    if (!included.ok) {
      fail(included.error);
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
    if (!count.ok) return fail(count.error);
    if (count.data >= MAX_ENTRIES) return res.status(409).json({ error: LIST_FULL });
  }

  switch (body.action) {
    case "coverage": {
      const current = await loadCoverage(db, engagement.id);
      if (!current.ok) return fail(current.error);
      if (body.areas.some((a) => !current.data.some((c) => c.area === a.area))) return res.status(400).json({ error: "That area isn't on this engagement's lists. Reload and try again." });
      const finishing = body.areas.filter((a) => a.status === "done").map((a) => a.area);
      if (finishing.length > 0) {
        const checklist = await loadChecklist(db, engagement.id);
        if (!checklist.ok) return fail(checklist.error);
        const unfinished = checklistProblem(finishing, checklist.data);
        if (unfinished) return res.status(409).json({ error: unfinished });
      }
      const saved = await saveCoverage(db, engagement.id, staffId, body.areas);
      if (!saved.ok && isReportBusy(saved.error)) return res.status(409).json({ error: REPORT_BUSY });
      if (!saved.ok) return fail(saved.error);
      await audit("engagement_coverage.updated", { areas: body.areas.map((a) => ({ area: a.area, status: a.status })) });
      return res.status(200).json({ ok: true });
    }
    case "coverage_lists": {
      const lists = readLists(body.lists);
      const current = await loadCoverage(db, engagement.id);
      if (!current.ok) return fail(current.error);
      // Dropping a list would drop what has been recorded in it from the report.
      const used = COVERAGE_LISTS.find((l) => !lists.includes(l.id) && current.data.some((c) => listOf(c.area) === l.id && c.status !== "not_started"));
      if (used) return res.status(409).json({ error: `Progress is already recorded in the ${used.name} list. Set its areas back to "Not started" before removing it.` });
      const checklist = await loadChecklist(db, engagement.id);
      if (!checklist.ok) return fail(checklist.error);
      const kept = fullCoverage(current.data, lists);
      const lost = current.data.find((c) => !kept.some((k) => k.area === c.area) && checklist.data.some((t) => t.status !== "not_started" && areaOfTest(t.test_id) === c.area));
      if (lost) return res.status(409).json({ error: `Tests already have results under ${areaName(lost.area)}. Set them back to "Not started" before changing the lists.` });
      const saved = await saveCoverageLists(db, engagement.id, staffId, lists);
      if (!saved.ok && isReportBusy(saved.error)) return res.status(409).json({ error: REPORT_BUSY });
      if (!saved.ok) return isMissingSchemaError(saved.error) ? res.status(503).json({ error: "Other lists aren't available yet (database migration 176 pending)." }) : fail(saved.error);
      await audit("engagement_coverage.lists_changed", { lists });
      return res.status(200).json({ ok: true });
    }
    case "import_findings":
    case "import_activity": {
      const findings = body.action === "import_findings";
      const done = await (findings ? importScanFindings : importScanActivity)(db, engagement, staffId);
      if (!done.ok) return fail(done.error);
      await audit(findings ? "engagement_finding.imported" : "engagement_activity.imported", { added: done.data.added });
      return res.status(200).json(done.data);
    }
    case "import_results": {
      const done = await importToolFindings(db, engagement, staffId, body.items);
      // 23514: the source column doesn't allow 'import' yet.
      if (!done.ok) return done.error.code === "23514" ? res.status(503).json({ error: "Bringing in results isn't available yet (database migration 159 pending)." }) : fail(done.error);
      await audit("engagement_finding.imported", { tool: body.items[0].checkId.split(":")[1], added: done.data.added });
      return res.status(200).json(done.data);
    }
    case "add_finding": {
      const host = await inScope(body.finding.host);
      if (!host) return;
      const { data, error } = await db
        .from("engagement_findings")
        .insert({ ...findingColumns(body.finding), engagement_id: engagement.id, owner: engagement.owner, source: "manual", host, check_id: `manual:${crypto.randomUUID().slice(0, 8)}`, created_by: staffId })
        .select("id")
        .single();
      if (error || !data) return fail(error, "Could not add the finding");
      const { id } = data as { id: string };
      await audit("engagement_finding.created", { finding_id: id, severity: body.finding.severity });
      return res.status(201).json({ id });
    }
    case "edit_finding": {
      if (tester && body.status) return res.status(403).json({ error: "An admin confirms or withdraws findings. Save it as a draft and tell us." });
      if (body.status === "withdrawn" && !body.withdrawnReason) return res.status(400).json({ error: "Say why it is being withdrawn: the customer sees the reason." });
      const now = new Date().toISOString();
      // A suggestion to rule it out was about what it said before.
      const changes: Record<string, unknown> = { ...findingColumns(body.changes ?? {}), ...NO_ANSWER, updated_at: now };
      if (body.status) {
        changes.status = body.status;
        changes.withdrawn_reason = body.status === "withdrawn" ? body.withdrawnReason : null;
        if (body.status === "confirmed") Object.assign(changes, { confirmed_at: now, confirmed_by: staffId });
      }
      let update = db.from("engagement_findings").update(changes).eq("id", body.findingId).eq("engagement_id", engagement.id).neq("status", "ruled_out");
      // What the customer has already been shown can be withdrawn with a reason, but never quietly disappear.
      if (body.status === "draft") update = update.eq("status", "draft");
      if (body.status === "withdrawn") update = update.eq("status", "confirmed");
      // In the write itself, so a tester can't change one as an admin confirms it.
      if (tester) update = update.eq("status", "draft");
      // What is confirmed is what the admin was looking at, not an edit that arrived since.
      if (body.status === "confirmed" && body.seen) update = update.eq("updated_at", body.seen);
      const { data, error } = await update.select("id, severity, status, evidence_sha256").maybeSingle();
      if (error) return fail(error);
      if (!data) return res.status(409).json({ error: "That finding has changed or can't make that move. Reload and check it. Only a confirmed finding can be withdrawn, one that was ruled out has to be reopened first, and a confirmed one can't go back to draft." });
      const verb = body.status === "confirmed" ? "confirmed" : body.status === "withdrawn" ? "withdrawn" : "updated";
      await audit(`engagement_finding.${verb}`, { finding_id: body.findingId, severity: (data as { severity: string }).severity, ...(body.changes?.evidence !== undefined ? { evidence_sha256: (data as { evidence_sha256?: string | null }).evidence_sha256 ?? null } : {}) }, (data as { status: string }).status === "draft" ? null : engagement.owner); // A draft stays out of the customer's own log.
      // Also when one already confirmed turns out to be critical. The alert goes once per finding.
      const { severity, status } = data as { severity: string; status: string };
      if (status === "confirmed" && severity === "critical") await alertCustomer(db, engagement, "critical_finding", body.findingId);
      if (body.status === "confirmed") {
        await queueFindingConfirmed(db, engagement, body.findingId, severity);
        await followTestTicketsNow(db, engagement.id, "make");
      }
      return res.status(200).json({ ok: true });
    }
    case "rule_out_finding":
    case "agree_rule_out": {
      const read = await db.from("engagement_findings").select("severity, worst_severity, status, rule_out_reason, rule_out_by, rule_out_at").eq("id", body.findingId).eq("engagement_id", engagement.id).maybeSingle();
      if (read.error) return fail(read.error);
      const finding = read.data as Pick<LiveFinding, "severity" | "worst_severity" | "status" | "rule_out_reason" | "rule_out_by" | "rule_out_at"> | null;
      if (finding?.status !== "draft") return res.status(409).json({ error: RULED_OUT_CHANGED });
      const now = new Date().toISOString();
      const agreeing = body.action === "agree_rule_out";
      const waiting = ruleOutStage(finding) === "waiting";
      if (agreeing && !waiting) return res.status(409).json({ error: "No admin has ruled this out yet, so there is nothing to agree to." });
      if (agreeing && finding.rule_out_by === staffId) return res.status(409).json({ error: "You ruled this one out, so a different admin has to agree." });
      if (tester && waiting) return res.status(409).json({ error: "An admin has already ruled this out. It is waiting for a second one." });
      const stage = tester ? "suggested" : !agreeing && needsSecondLook(finding, secondApproverRequired()) ? "waiting" : "done";
      const answer = agreeing
        ? { rule_out_agreed_by: staffId }
        : { rule_out_reason: body.reason, rule_out_note: body.note, ...(tester ? { rule_out_suggested_by: staffId } : { rule_out_by: staffId }) };
      const { data, error } = await db
        .from("engagement_findings")
        .update({ ...answer, rule_out_at: now, updated_at: now, ...(stage === "done" ? { status: "ruled_out" } : {}) })
        .eq("id", body.findingId)
        .eq("engagement_id", engagement.id)
        .eq("status", "draft")
        // Decided on what was on screen, not an edit or another answer that arrived since.
        .eq("updated_at", body.seen)
        .select("id")
        .maybeSingle();
      if (error) return fail(error);
      if (!data) return res.status(409).json({ error: RULED_OUT_CHANGED });
      await audit(stage === "done" ? "engagement_finding.ruled_out" : "engagement_finding.rule_out_asked", {
        finding_id: body.findingId,
        severity: finding.severity,
        reason: agreeing ? finding.rule_out_reason : body.reason,
        ...(stage === "done" ? { second_person: agreeing } : { stage }),
      });
      return res.status(200).json({ ok: true, stage });
    }
    case "reopen_finding": {
      const { data, error } = await db
        .from("engagement_findings")
        .update({ ...NO_ANSWER, status: "draft", updated_at: new Date().toISOString() })
        .eq("id", body.findingId)
        .eq("engagement_id", engagement.id)
        .in("status", ["draft", "ruled_out"])
        .not("rule_out_reason", "is", null)
        .select("id")
        .maybeSingle();
      if (error) return fail(error);
      if (!data) return res.status(409).json({ error: "That finding isn't ruled out any more. Reload and check it." });
      await audit("engagement_finding.reopened", { finding_id: body.findingId });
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
          created_by: staffId,
        })
        .select("id")
        .single();
      if (error || !data) return fail(error, "Could not add the entry");
      const { id } = data as { id: string };
      await audit("engagement_activity.created", { activity_id: id });
      return res.status(201).json({ id });
    }
    case "share_activity": {
      const { data, error } = await db.from("engagement_activity").update({ shared_at: new Date().toISOString() }).eq("engagement_id", engagement.id).in("id", body.activityIds).is("shared_at", null).select("id");
      if (error) return fail(error);
      await audit("engagement_activity.shared", { count: data?.length ?? 0 });
      return res.status(200).json({ shared: data?.length ?? 0 });
    }
    case "delete_activity": {
      let entry = db.from("engagement_activity").delete().eq("engagement_id", engagement.id).eq("id", body.activityId).is("shared_at", null);
      if (tester) entry = entry.eq("created_by", staffId);
      const { data, error } = await entry.select("id");
      if (error) return fail(error);
      if (!data?.length) return res.status(409).json({ error: tester ? "You can delete only an entry you added that the customer hasn't been shown." : "Only an entry the customer hasn't been shown can be deleted." });
      await audit("engagement_activity.deleted", { activity_id: body.activityId });
      return res.status(200).json({ ok: true });
    }
  }
}
