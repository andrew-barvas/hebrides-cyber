// POST /api/scans/{id}/retest-finding — the "recheck this one finding now"
// half of E-30 (docs/ENHANCEMENTS.md), harvested from Closed Door Security's
// PTaaS retest loop. Session or API key (same shape as ai-fix.ts/
// create-ticket.ts: a bounded, ownership-checked, cost-bearing click action,
// not "create a scan" — run-scan.ts's session-only restriction doesn't apply
// here).
//
// POST starts a scan. There is no way to run just one check: runAllChecks()
// and the extended tools in scanExecution.ts each run as one unit.
//   - A base-suite finding: a fast on-demand scan, as any "Scan now" click.
//     The answer has its scanId, and GET on that scan gives the outcome.
//   - A deep-check finding (extendedToolCheckIds.ts): the on-demand path runs
//     none of those tools, so this queues the site's own scheduled scan now,
//     with whatever profile the customer chose, and never the offensive ones.
//     The worker makes the scan row when it starts, so scanId is null.
//
// GET ?checkId= on the new scan says what it proved: still present, fixed, or
// not checked. "Not seen" is only "fixed" if the check that found it ran.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { checkRateLimit } from "@/lib/rateLimit";
import { triggerOnDemandWorkflow, triggerPortToolsWorkflow } from "@/lib/onDemandScanTrigger";
import { isExtendedToolFinding } from "@/lib/extendedToolCheckIds";
import { fullRetestRefusal, retestOutcome, type RetestBundle, type RetestTarget } from "@/lib/findingRetest";
import { planGate } from "@/lib/planAccess";
import { callerCanActFor } from "@/lib/teamAccess";
import type { Finding, ScanResults } from "@/lib/scanners";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";

const bodySchema = z.object({
  checkId: z.string().min(1, "checkId is required"),
});

const ROUTE = "scans/[id]/retest-finding";
/** Full scans take up to an hour of tool time each, so far fewer than quick ones. */
const FULL_RETEST_LIMIT = { max: 3, windowSeconds: 24 * 60 * 60 };

async function getOutcome(req: NextApiRequest, res: NextApiResponse, callerId: string) {
  const checkId = req.query.checkId;
  if (typeof checkId !== "string" || !checkId) return res.status(400).json({ error: "checkId is required" });
  const scanId = req.query.id as string;
  const { data: scan, error } = await supabaseAdmin.from("scans").select("id, owner, status").eq("id", scanId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  if (scan.owner !== callerId && !(await callerCanActFor(supabaseAdmin, callerId, scan.owner))) return res.status(403).json({ error: "Forbidden" });
  if (scan.status === "failed") return res.status(200).json({ outcome: "failed" });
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

/** Queues the site's own scheduled scan now, for a finding only a deep check can confirm. */
async function queueFullRetest(res: NextApiResponse, ownerId: string, targetUrl: string, checkId: string) {
  const gate = await planGate(supabaseAdmin, ownerId, "basic");
  if (gate === "error") return res.status(503).json({ error: "We couldn't check your plan just now. Please try again shortly." });
  if (gate === "denied") return res.status(403).json({ error: "Deep checks need an active plan." });

  const { data: target, error: targetError } = await supabaseAdmin
    .from("monitored_targets")
    .select("scan_profile, scan_bundle_id, scan_window_start, scan_window_end, scan_window_tz")
    .eq("owner", ownerId)
    .eq("target_url", targetUrl)
    .maybeSingle();
  if (targetError) return respondInternalError(res, ROUTE, targetError);
  let bundle: RetestBundle = null;
  if (target?.scan_bundle_id) {
    const read = await supabaseAdmin.from("scan_bundles").select("base_profile, tool_overrides").eq("id", target.scan_bundle_id).maybeSingle();
    if (read.error) return respondInternalError(res, ROUTE, read.error);
    bundle = read.data as RetestBundle;
  }
  const refusal = fullRetestRefusal(checkId, target as RetestTarget | null, bundle, new Date());
  if (refusal) return res.status(400).json({ error: refusal, code: "not_retestable" });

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

  const { data: scan } = await supabaseAdmin.from("scans").select("id, owner, target_url").eq("id", scanId).maybeSingle();
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  const isOwner = scan.owner === caller.ownerId;
  if (!isOwner && !(await callerCanActFor(supabaseAdmin, caller.ownerId, scan.owner))) {
    return res.status(403).json({ error: "Forbidden" });
  }
  // Q4 #18: a team 'admin'/'developer' can retest on the owner's behalf; the
  // new scan/job rows still belong to the owner (scan.owner), not the caller.
  const actingOwnerId = scan.owner;

  const { data: result } = await supabaseAdmin
    .from("scan_results")
    .select("results")
    .eq("scan_id", scanId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (!result) return res.status(404).json({ error: "No results for this scan yet" });

  const stored = result.results as ScanResults & { findings?: Finding[] };
  const finding = (stored.findings ?? []).find((f) => f.checkId === checkId);
  if (!finding) return res.status(404).json({ error: `No finding with checkId "${checkId}" on this scan` });

  if (isExtendedToolFinding(checkId)) return queueFullRetest(res, actingOwnerId, scan.target_url, checkId);

  // owner_verified: true is display-only here, not a security shortcut —
  // src/scripts/run-queued-scan-jobs.ts's runOne() unconditionally
  // re-checks isDomainVerified() against the verifications table for every
  // job regardless of this flag, before ever calling executeScan(). The
  // real gate is enforced downstream either way; this just avoids making a
  // retest of an already-verified domain sit through the proof-token dance
  // run-scan.ts's fresh-scan flow needs.
  const { data: newScan, error: insertError } = await supabaseAdmin
    .from("scans")
    .insert({ owner: actingOwnerId, target_url: scan.target_url, status: "running", owner_verified: true })
    .select("id")
    .single();
  if (insertError || !newScan) return respondInternalError(res, ROUTE, insertError, { publicMessage: "Failed to create retest scan" });

  const { error: jobError } = await supabaseAdmin.from("scan_jobs").insert({
    owner: actingOwnerId,
    target_url: scan.target_url,
    scan_id: newScan.id,
    status: "pending",
  });
  if (jobError) {
    await supabaseAdmin.from("scans").update({ status: "failed" }).eq("id", newScan.id);
    return respondInternalError(res, ROUTE, jobError, { publicMessage: "Failed to queue retest." });
  }

  await triggerOnDemandWorkflow();

  return res.status(202).json({ ok: true, scanId: newScan.id, status: "queued", checkId });
}
