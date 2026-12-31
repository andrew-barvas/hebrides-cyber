// POST /api/scans/{id}/retest-finding — the "recheck this one finding now"
// half of E-30 (docs/ENHANCEMENTS.md), harvested from Closed Door Security's
// PTaaS retest loop. Session or API key (same shape as ai-fix.ts/
// create-ticket.ts: a bounded, ownership-checked, cost-bearing click action,
// not "create a scan" — run-scan.ts's session-only restriction doesn't apply
// here).
//
// POST runs the smallest thing that can answer honestly:
//   - A base-suite finding: a fast on-demand scan, as any "Scan now" click.
//     The answer has its scanId, and GET on that scan gives the outcome.
//   - A deep finding its own tool can answer alone (recheckTools): only that
//     tool, at the site's own profile (findingRecheck.ts). Also has a scanId,
//     with mode "tool". Nothing else about the site changes.
//   - Any other deep finding: the site's own scheduled scan, now, with whatever
//     profile the customer chose, and never the offensive ones. The worker makes
//     the scan row when it starts, so scanId is null, with mode "full".
//
// GET ?checkId= on the new scan says what it proved: still present, fixed, or
// not checked. "Not seen" is only "fixed" if the check that found it ran.
import { isOffLimits, OFF_LIMITS_TEXT } from "@/lib/assetRegister/ownershipState";
import { siteMark } from "@/lib/assetRegister/ownershipStore";
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { checkRateLimit } from "@/lib/rateLimit";
import { triggerOnDemandWorkflow, triggerPortToolsWorkflow } from "@/lib/onDemandScanTrigger";
import { isExtendedToolFinding } from "@/lib/extendedToolCheckIds";
import { fullRetestRefusal, recheckTools, retestOutcome } from "@/lib/findingRetest";
import { findingCheckIds } from "@/lib/findingConsolidation";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { loadRetestSite } from "@/lib/retestSite";
import { planGate } from "@/lib/planAccess";
import { callerCanActFor } from "@/lib/teamAccess";
import { ownCheckRefusal } from "@/lib/ownCheckRefusal";
import type { Finding, ScanResults } from "@/lib/scanners";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";

const bodySchema = z.object({
  checkId: z.string().min(1, "checkId is required"),
});

const ROUTE = "scans/[id]/retest-finding";
/** Full scans take up to an hour of tool time each, so far fewer than quick ones. */
const FULL_RETEST_LIMIT = { max: 3, windowSeconds: 24 * 60 * 60 };
/** One tool takes minutes, not an hour. */
const TOOL_RETEST_LIMIT = { max: 10, windowSeconds: 24 * 60 * 60 };

async function getOutcome(req: NextApiRequest, res: NextApiResponse, callerId: string) {
  const checkId = req.query.checkId;
  if (typeof checkId !== "string" || !checkId) return res.status(400).json({ error: "checkId is required" });
  const scanId = req.query.id as string;
  const { data: scan, error } = await supabaseAdmin.from("scans").select("id, owner, status").eq("id", scanId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  if (scan.owner !== callerId && !(await callerCanActFor(supabaseAdmin, callerId, scan.owner))) return res.status(403).json({ error: "Forbidden" });
  if (scan.status === "failed") return res.status(200).json({ outcome: "failed" });
  if (scan.status === "rechecked") {
    const { data: job, error: jobError } = await supabaseAdmin.from("scan_jobs").select("retest_outcome").eq("scan_id", scanId).limit(1).maybeSingle();
    if (jobError) return respondInternalError(res, ROUTE, jobError);
    return res.status(200).json({ outcome: job?.retest_outcome ?? "not_checked" });
  }
  if (scan.status !== "completed") return res.status(200).json({ outcome: "running" });
  const { data: result, error: resultError } = await supabaseAdmin
    .from("scan_results")
    .select("results")
    .eq("scan_id", scanId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (resultError) return respondInternalError(res, ROUTE, resultError);
  if (!result) return res.status(200).json({ outcome: "not_checked" });
  return res.status(200).json({ outcome: retestOutcome(checkId, result.results as Parameters<typeof retestOutcome>[1]) });
}

/** A finding only a deep check can confirm: its own tool where that is enough, otherwise the site's scheduled scan, now. */
async function queueDeepRetest(res: NextApiResponse, ownerId: string, targetUrl: string, finding: Finding & { checkId: string }) {
  const { checkId } = finding;
  const gate = await planGate(supabaseAdmin, ownerId, "basic");
  if (gate === "error") return res.status(503).json({ error: "We couldn't check your plan just now. Please try again shortly." });
  if (gate === "denied") return res.status(403).json({ error: "Deep checks need an active plan." });

  const loaded = await loadRetestSite(supabaseAdmin, ownerId, targetUrl);
  if (!loaded.ok) return respondInternalError(res, ROUTE, loaded.error);
  const refusal = fullRetestRefusal(checkId, loaded.site.target, loaded.site.bundle, new Date());
  if (refusal) return res.status(400).json({ error: refusal, code: "not_retestable" });

  const checkIds = findingCheckIds(finding);
  if (recheckTools(checkIds)) {
    const waiting = await supabaseAdmin.from("scan_jobs").select("scan_id, retest_check_ids").eq("owner", ownerId).eq("target_url", targetUrl).in("status", ["pending", "running"]).not("retest_check_ids", "is", null).limit(50);
    // Before migration 120 the full scan below still answers it.
    if (!isMissingSchemaError(waiting.error)) {
      if (waiting.error) return respondInternalError(res, ROUTE, waiting.error);
      const same = ((waiting.data ?? []) as Array<{ scan_id: string | null; retest_check_ids: string[] | null }>).find((j) => j.scan_id && j.retest_check_ids?.[0] === checkId);
      if (same) return res.status(202).json({ ok: true, scanId: same.scan_id, status: "queued", checkId, mode: "tool" });
      const limit = await checkRateLimit(ownerId, "retest-finding-tool", TOOL_RETEST_LIMIT);
      if (!limit.allowed) {
        res.setHeader("Retry-After", String(limit.retryAfterSeconds));
        return res.status(429).json({ error: "You've used today's ten deep rechecks. The next scheduled scan will check this too.", retryAfterSeconds: limit.retryAfterSeconds });
      }
      const newScanId = await queueRetestScan(res, ownerId, targetUrl, { retest_check_ids: checkIds });
      if (!newScanId) return;
      await triggerPortToolsWorkflow();
      return res.status(202).json({ ok: true, scanId: newScanId, status: "queued", checkId, mode: "tool" });
    }
  }

  // The scheduled scan's own job (no scan yet, no narrowed profile) answers this
  // too, but only if it hasn't started: a running one may be past this check.
  const { data: queued, error: queuedError } = await supabaseAdmin
    .from("scan_jobs")
    .select("id")
    .eq("owner", ownerId)
    .eq("target_url", targetUrl)
    .eq("status", "pending")
    .is("scan_id", null)
    .is("scan_profile", null)
    .limit(1);
  if (queuedError) return respondInternalError(res, ROUTE, queuedError);
  if (!queued?.length) {
    const limit = await checkRateLimit(ownerId, "retest-finding-full", FULL_RETEST_LIMIT);
    if (!limit.allowed) {
      res.setHeader("Retry-After", String(limit.retryAfterSeconds));
      return res.status(429).json({ error: "You've used today's three deep rechecks. The next scheduled scan will check this too.", retryAfterSeconds: limit.retryAfterSeconds });
    }
    const { error: jobError } = await supabaseAdmin.from("scan_jobs").insert({ owner: ownerId, target_url: targetUrl });
    if (jobError) return respondInternalError(res, ROUTE, jobError, { publicMessage: "Failed to queue retest." });
  }
  await triggerPortToolsWorkflow();
  return res.status(202).json({ ok: true, scanId: null, status: "queued", checkId, mode: "full" });
}

/** The scan a retest reports through, and its job. Null once an error has been answered. */
async function queueRetestScan(res: NextApiResponse, ownerId: string, targetUrl: string, job: { retest_check_ids?: string[] } = {}): Promise<string | null> {
  // owner_verified: true is display-only here, not a security shortcut —
  // src/scripts/run-queued-scan-jobs.ts's runOne() unconditionally
  // re-checks isDomainVerified() against the verifications table for every
  // job regardless of this flag, before ever calling executeScan(). The
  // real gate is enforced downstream either way; this just avoids making a
  // retest of an already-verified domain sit through the proof-token dance
  // run-scan.ts's fresh-scan flow needs.
  const { data: newScan, error: insertError } = await supabaseAdmin
    .from("scans")
    .insert({ owner: ownerId, target_url: targetUrl, status: "running", owner_verified: true })
    .select("id")
    .single();
  if (insertError || !newScan) {
    respondInternalError(res, ROUTE, insertError, { publicMessage: "Failed to create retest scan" });
    return null;
  }
  const { error: jobError } = await supabaseAdmin.from("scan_jobs").insert({ owner: ownerId, target_url: targetUrl, scan_id: newScan.id, status: "pending", ...job });
  if (jobError) {
    await supabaseAdmin.from("scans").update({ status: "failed" }).eq("id", newScan.id);
    respondInternalError(res, ROUTE, jobError, { publicMessage: "Failed to queue retest." });
    return null;
  }
  return newScan.id as string;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  if (req.method === "GET") return getOutcome(req, res, caller.ownerId);

  const limit = await checkRateLimit(caller.ownerId, "retest-finding");
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded — try again later", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const scanId = req.query.id as string;
  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;
  const { checkId } = parsed;

  const { data: scan, error: scanError } = await supabaseAdmin.from("scans").select("id, owner, target_url").eq("id", scanId).maybeSingle();
  if (scanError) return respondInternalError(res, "scans/[id]/retest-finding", scanError);
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  const isOwner = scan.owner === caller.ownerId;
  if (!isOwner && !(await callerCanActFor(supabaseAdmin, caller.ownerId, scan.owner))) {
    return res.status(403).json({ error: "Forbidden" });
  }
  // Q4 #18: a team 'admin'/'developer' can retest on the owner's behalf; the
  // new scan/job rows still belong to the owner (scan.owner), not the caller.
  const actingOwnerId = scan.owner;
  const mark = await siteMark(supabaseAdmin, actingOwnerId, scan.target_url);
  if (mark === "error") return respondInternalError(res, ROUTE, null, { publicMessage: "Could not check whether this site may be scanned. Try again shortly." });
  if (isOffLimits(mark)) return res.status(409).json({ error: OFF_LIMITS_TEXT[mark], code: "off_limits" });

  const { data: result, error: resultError } = await supabaseAdmin
    .from("scan_results")
    .select("results")
    .eq("scan_id", scanId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (resultError) return respondInternalError(res, "scans/[id]/retest-finding", resultError);
  if (!result) return res.status(404).json({ error: "No results for this scan yet" });

  const stored = result.results as ScanResults & { findings?: Finding[] };
  const finding = (stored.findings ?? []).find((f) => f.checkId === checkId);
  if (!finding) return res.status(404).json({ error: `No finding with checkId "${checkId}" on this scan` });
  const ownCheck = await ownCheckRefusal(supabaseAdmin, actingOwnerId, checkId);
  if (ownCheck.error) return respondInternalError(res, ROUTE, ownCheck.error);
  if (ownCheck.refusal) return res.status(400).json({ error: ownCheck.refusal, code: "not_retestable" });

  if (isExtendedToolFinding(checkId)) return queueDeepRetest(res, actingOwnerId, scan.target_url, { ...finding, checkId });

  const newScanId = await queueRetestScan(res, actingOwnerId, scan.target_url);
  if (!newScanId) return;
  await triggerOnDemandWorkflow();

  return res.status(202).json({ ok: true, scanId: newScanId, status: "queued", checkId });
}
