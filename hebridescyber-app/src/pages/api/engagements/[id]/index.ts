// GET   /api/engagements/{id} — the engagement status page's read: the record,
//       scope (with each host's current linked authorisation), contacts and
//       testing windows. The owner or an admin (whose look is
//       recorded), session only. Someone else's
//       engagement is a 404, like one that doesn't exist.
// PATCH /api/engagements/{id} — move an engagement on one state, and record its
// window, expiry, customer name, signed contract and signed rules of engagement.
// Admin session only. Moving to authorised takes the `version` of the details the
// admin was shown (detailsVersion from the GET), and is refused if they have
// changed since. Stopping isn't here: `aborted` goes through /abort, the one
// path that also revokes authorisations.
//
// Moving to a state grants nothing by itself, and this route sends nothing to any
// target. Those details can only change before the engagement is authorised, so
// what was checked at that point is what stays on record.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { authenticateApiRequest } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { alertCustomer } from "@/lib/engagementAlerts";
import { auditEvidenceRead, detailsEditors, eraseSecretsAtEnd, loadHandling, secondApproverRequired } from "@/lib/engagementHandling";
import { isPaused } from "@/lib/engagementPauseRules";
import {
  checkTestingWindows,
  failure,
  isEditableState,
  loadContacts,
  loadEngagement,
  loadEngagementView,
  loadIncludedHostFacts,
  loadTestingWindows,
  sendEngagementFailure,
  updateEngagement,
} from "@/lib/engagements";
import { isSignedInFuture, transitionBlockers, type TransitionFacts } from "@/lib/exploitability/scope/engagementState";
import { isUuid } from "@/lib/exploitabilityApi";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]";

const bodySchema = z
  .object({
    to: z.enum(["scoped", "authorised", "in_window", "reported", "closed"]).optional(),
    version: z.number().int().min(0).optional(),
    windowStart: z.string().datetime().optional(),
    windowEnd: z.string().datetime().optional(),
    expiresAt: z.string().datetime().optional(),
    customerName: z.string().trim().min(1).max(200).optional(),
    contract: z
      .object({
        signedAt: z.string().datetime(),
        signedByName: z.string().trim().min(1).max(200),
        signedByRole: z.string().trim().min(1).max(200),
        documentRef: z.string().trim().min(1).max(300).optional(),
      })
      .optional(),
    // A reference to the signed rules-of-engagement document (where it is filed,
    // and its version), never the document itself. The hash, when given, pins the
    // exact file that was signed.
    roe: z
      .object({
        documentRef: z.string().trim().min(1).max(300),
        documentSha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
        signedAt: z.string().datetime(),
        signedByName: z.string().trim().min(1).max(200),
        signedByRole: z.string().trim().min(1).max(200),
      })
      .optional(),
  })
  .refine((b) => b.to || b.windowStart || b.windowEnd || b.expiresAt || b.customerName || b.contract || b.roe, { message: "Nothing to change." })
  .refine((b) => b.to !== "authorised" || b.version !== undefined, { message: "Say which version of the details is being authorised. Reload the page and try again." });

const CONFLICT = "The engagement changed while this request was running. Reload and try again.";

async function view(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Engagements can only be viewed from a logged-in session, not with an API key." });

  const id = req.query.id;
  if (!isUuid(id)) return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  // Before the details, so a change in between leaves an old version, which can't approve.
  const handling = await loadHandling(supabaseAdmin, id);
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);
  const isOwner = loaded.data.owner === caller.ownerId;
  if (!isOwner && !(await requireAdmin(req))) return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  const shown = await loadEngagementView(supabaseAdmin, loaded.data);
  if (shown.status !== "ok") return sendEngagementFailure(res, ROUTE, shown);
  if (!isOwner) await auditEvidenceRead(supabaseAdmin, caller.ownerId, id, ROUTE);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ ...shown.data, detailsVersion: handling.ok ? handling.data.details_version : null });
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === "GET") return view(req, res);
  if (req.method !== "PATCH") {
    res.setHeader("Allow", "GET, PATCH");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Forbidden" });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  if ([body.contract, body.roe].some((d) => d && isSignedInFuture(d.signedAt, new Date()))) {
    return res.status(400).json({ error: "The signed date can't be in the future." });
  }

  const id = req.query.id;
  if (!isUuid(id)) return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  // Everything checked below is read after this version, and the write needs it
  // to be current still, so a change made in between is never approved unseen.
  const handling = await loadHandling(supabaseAdmin, id);
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);
  const engagement = loaded.data;

  const changes: Record<string, unknown> = {};
  const detailFields: string[] = [];
  if (body.windowStart || body.windowEnd || body.expiresAt || body.customerName || body.contract || body.roe) {
    if (!isEditableState(engagement.state)) {
      return res.status(409).json({ error: "The engagement's details can't change once it is authorised.", state: engagement.state });
    }
    if (body.windowStart) changes.window_start = body.windowStart;
    if (body.windowEnd) changes.window_end = body.windowEnd;
    if (body.windowStart || body.windowEnd) detailFields.push("window");
    if (body.expiresAt) {
      changes.expires_at = body.expiresAt;
      detailFields.push("expiry");
    }
    if (body.customerName) {
      changes.customer_name = body.customerName;
      detailFields.push("customer");
    }
    if (body.contract) {
      changes.contract_signed_at = body.contract.signedAt;
      changes.contract_signed_by_name = body.contract.signedByName;
      changes.contract_signed_by_role = body.contract.signedByRole;
      if (body.contract.documentRef) changes.contract_document_ref = body.contract.documentRef;
      detailFields.push("contract");
    }
    if (body.roe) {
      changes.roe_document_ref = body.roe.documentRef;
      changes.roe_document_sha256 = body.roe.documentSha256 ?? null;
      changes.roe_signed_at = body.roe.signedAt;
      changes.roe_signed_by_name = body.roe.signedByName;
      changes.roe_signed_by_role = body.roe.signedByRole;
      detailFields.push("rules_of_engagement");
    }
  }

  const windowStart = body.windowStart ?? engagement.window_start;
  const windowEnd = body.windowEnd ?? engagement.window_end;
  const expiresAt = body.expiresAt ?? engagement.expires_at;
  if (windowStart && windowEnd && Date.parse(windowEnd) <= Date.parse(windowStart)) {
    return res.status(400).json({ error: "windowEnd must be after windowStart" });
  }
  if (expiresAt && windowEnd && Date.parse(expiresAt) < Date.parse(windowEnd)) {
    return res.status(400).json({ error: "expiresAt can't be before windowEnd" });
  }
  // Moving the overall window must not strand a testing window outside it.
  if (body.windowStart || body.windowEnd) {
    const slots = await loadTestingWindows(supabaseAdmin, id);
    if (slots.status !== "ok") return sendEngagementFailure(res, ROUTE, slots);
    const problem = checkTestingWindows({ window_start: windowStart, window_end: windowEnd }, slots.data.map((w) => ({ startsAt: w.starts_at, endsAt: w.ends_at })));
    if (problem) return res.status(409).json({ error: "A testing window would fall outside the new engagement window. Change the testing windows first.", reason: problem.problem });
  }

  let version: number | undefined;
  let editors: string[] = [];
  if (detailFields.length > 0 || body.to === "authorised") {
    if (!handling.ok) return sendEngagementFailure(res, ROUTE, failure(handling.error));
    version = handling.data.details_version;
    editors = detailsEditors(handling.data);
    if (body.version !== undefined && body.version !== version) {
      return res.status(409).json({ error: "The engagement's details have changed since you opened it. Reload the page and check them again." });
    }
  }
  if (detailFields.length > 0 && version !== undefined) {
    // Changing a detail and authorising in one request is still one person.
    if (!editors.includes(adminId)) editors.push(adminId);
    Object.assign(changes, { details_version: version + 1, details_changed_by: adminId, details_editors: editors });
  }

  const now = new Date();
  if (body.to) {
    let includedHosts: TransitionFacts["includedHosts"] = [];
    let emergencyContacts = 0;
    let secondApprover: TransitionFacts["secondApprover"];
    if (body.to === "authorised") {
      if (secondApproverRequired()) secondApprover = { editors, approver: adminId };
      const facts = await loadIncludedHostFacts(supabaseAdmin, { ...engagement, window_start: windowStart, window_end: windowEnd }, now);
      if (facts.status !== "ok") return sendEngagementFailure(res, ROUTE, facts);
      includedHosts = facts.data;
      const contacts = await loadContacts(supabaseAdmin, id);
      if (contacts.status !== "ok") return sendEngagementFailure(res, ROUTE, contacts);
      emergencyContacts = contacts.data.filter((c) => c.kind === "emergency").length;
    }
    const blockers = transitionBlockers(
      engagement.state,
      body.to,
      {
        contractSignedAt: body.contract?.signedAt ?? engagement.contract_signed_at,
        contractDocumentRef: body.contract?.documentRef ?? engagement.contract_document_ref,
        windowStart,
        windowEnd,
        roeSignedAt: body.roe?.signedAt ?? engagement.roe_signed_at,
        roeDocumentRef: body.roe?.documentRef ?? engagement.roe_document_ref,
        expiresAt,
        secondApprover,
        paused: isPaused(engagement),
        emergencyContacts,
        includedHosts,
      },
      now,
    );
    if (blockers.length > 0) {
      return res.status(409).json({ error: "The engagement can't move to that state.", ...blockers[0], blockers, state: engagement.state });
    }
    changes.state = body.to;
    if (body.to === "authorised") Object.assign(changes, { approved_by: adminId, approved_at: now.toISOString(), approved_version: changes.details_version ?? version });
    if (body.to === "in_window") changes.testing_started_at = now.toISOString();
    if (body.to === "reported") changes.testing_finished_at = now.toISOString();
    if (body.to === "closed") changes.closed_at = now.toISOString();
  }

  const updated = await updateEngagement(supabaseAdmin, id, engagement.state, changes, version);
  if (updated.status !== "ok") return sendEngagementFailure(res, ROUTE, updated);
  if (!updated.data) return res.status(409).json({ error: CONFLICT });

  if (body.to === "in_window") await alertCustomer(supabaseAdmin, engagement, "testing_started");
  if (body.to === "closed") await eraseSecretsAtEnd(supabaseAdmin, engagement, adminId);
  if (detailFields.length > 0) {
    await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: engagement.owner, action: "engagement.updated", resourceType: "engagement", resourceId: id, metadata: { fields: detailFields } });
  }
  if (body.to) {
    await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: engagement.owner, action: "engagement.state_changed", resourceType: "engagement", resourceId: id, metadata: { from: engagement.state, to: body.to } });
  }
  return res.status(200).json({ engagement: updated.data });
}
