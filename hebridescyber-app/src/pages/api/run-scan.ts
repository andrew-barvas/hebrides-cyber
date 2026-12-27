// Two-step scan flow — POST with { targetUrl } (no scanId) to create a scan
// and get a proofToken back, then POST again with { scanId } and an
// X-Scan-Token header set to that token to actually run it.
//
// Rebuilt as a Next.js API route (deploys via the same Azure Static Web
// Apps pipeline as the rest of the app — see .github/workflows/deploy.yml)
// rather than as a separate standalone Azure Functions app. That second app
// (src/functions/run-scan) was never actually deployable — no host.json, no
// Functions-specific package.json, no real @azure/functions registration —
// and this file itself used to be a stale, independently-drifted duplicate
// of it (missing the free-tier cap, admin bypass, shared executeScan(), and
// every other fix built around those). One implementation now, reused by
// every path that runs a scan: this route, the scheduled queue's workers
// (src/scripts/run-queued-scan-jobs.ts), and the public API
// (src/pages/api/v1/scans.ts).
//
// Session-only: nothing calls this with a service/scheduled credential
// anymore — the scheduled queue calls executeScan() directly instead of
// going through this HTTP round-trip (see src/scripts/enqueue-scheduled-scans.ts).
import type { NextApiRequest, NextApiResponse } from "next";
import { refusalText, siteMark } from "@/lib/assetRegister/ownershipStore";
import { isOffLimits } from "@/lib/assetRegister/ownershipState";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { validateNoSsrf, isDomainVerified } from "@/lib/ownership";
import { checkRateLimit } from "@/lib/rateLimit";
import { isFreeTierExhausted, FREE_TIER_EXHAUSTED_MESSAGE } from "@/lib/freeTier";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { triggerOnDemandWorkflow } from "@/lib/onDemandScanTrigger";
import { parseBody } from "@/lib/validate";
import { customerFailureText } from "@/lib/scanFailure";
import { respondInternalError } from "@/lib/apiError";

const bodySchema = z.object({
  targetUrl: z.string().url().optional(),
  scanId: z.string().optional(),
});

// Defaults to requiring real DNS/file domain verification. Set
// ALLOW_DEV_TOKEN_VERIFICATION=true only for local dev — see
// src/lib/ownership.ts and docs/security.md.
const allowDevTokenVerification = process.env.ALLOW_DEV_TOKEN_VERIFICATION === "true";

// Scan results can be large.
export const config = { api: { bodyParser: { sizeLimit: "1mb" } } };

async function isOwnershipVerified(
  ownerId: string,
  targetUrl: string,
  proofToken: string,
  req: NextApiRequest
): Promise<boolean> {
  if (await isDomainVerified(supabaseAdmin, ownerId, targetUrl)) return true;
  if (!allowDevTokenVerification) return false;
  // A site marked as not to be tested stays that way in development too.
  const mark = await siteMark(supabaseAdmin, ownerId, targetUrl);
  if (mark === "error" || isOffLimits(mark)) return false;

  // DEV-ONLY fallback — proves the caller received the token from step 1,
  // NOT that they control the domain.
  const supplied = (req.headers["x-scan-token"] as string | undefined) ?? (req.query.verification as string | undefined);
  if (!supplied) return false;
  const a = Buffer.from(supplied);
  const b = Buffer.from(proofToken);
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  try {
    return await handleScan(req, res);
  } catch (err) {
    return respondInternalError(res, "run-scan", err as Error);
  }
}

async function handleScan(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Scans can only be run from a logged-in session, not with an API key — use POST /api/v1/scans instead." });
  }

  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;
  const { targetUrl, scanId } = parsed;

  // --- Step 1: create a new scan, return a proof token -----------------
  if (!scanId) {
    if (!targetUrl) return res.status(400).json({ error: "targetUrl is required to create a scan" });

    // Dedupe BEFORE the rate limit and SSRF/free-tier checks: if this owner
    // already has a scan for this exact target in flight, return that one
    // instead of stacking a duplicate — and don't charge a repeated click
    // against the rate budget. Without this, clicking "Run scan" more than
    // once (or a queue that looked stuck and got clicked repeatedly, then
    // drained all at once) piled up dozens of identical scans. Scoped to the
    // last 30 minutes so a genuinely stuck/abandoned scan never blocks a
    // fresh one, and only to states that are actually progressing.
    const inflightSince = new Date(Date.now() - 30 * 60 * 1000).toISOString();
    const { data: inflight, error: inflightError } = await supabaseAdmin
      .from("scans")
      .select("id, proof_token, status")
      .eq("owner", caller.ownerId)
      .eq("target_url", targetUrl)
      .in("status", ["pending", "queued", "running"])
      .gt("created_at", inflightSince)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();
    // Starting one anyway could stack a second scan on the first.
    if (inflightError) return respondInternalError(res, "run-scan", inflightError, { publicMessage: "Could not start the scan. Try again." });
    if (inflight) {
      return res.status(200).json({
        scanId: inflight.id,
        // "pending" still needs verifying/enqueuing on the next step-2 poll;
        // queued/running just resume polling.
        status: inflight.status === "pending" ? "awaiting_verification" : inflight.status,
        proofToken: inflight.proof_token,
        deduped: true,
        message: "A scan for this URL is already in progress — reusing it instead of starting another.",
      });
    }

    // Rate-limited here, not for the whole handler — step 2 below is
    // polled by the dashboard every 4s for up to ~3 minutes while a scan
    // runs (see startScan() in src/app/dashboard/page.tsx), which alone
    // needs up to 45 calls. Applying MAX_REQUESTS=10/hr across both steps
    // meant a single scan's own legitimate status polling could exhaust
    // the limit before the scan even finished, returning 429 on a request
    // that did nothing but ask "is it done yet." Only scan *creation* is
    // rate-limited; polling an already-queued scan isn't a new unit of
    // work and shouldn't count against the same budget.
    const limit = await checkRateLimit(caller.ownerId);
    if (!limit.allowed) {
      res.setHeader("Retry-After", String(limit.retryAfterSeconds ?? 60));
      return res.status(429).json({ error: "Rate limit exceeded — try again later", retryAfterSeconds: limit.retryAfterSeconds });
    }

    let freeScansUsedUp: boolean;
    try {
      freeScansUsedUp = await isFreeTierExhausted(supabaseAdmin, caller.ownerId);
    } catch (err) {
      return respondInternalError(res, "run-scan", err as Error, { publicMessage: "Could not check your plan. Try again." });
    }
    if (freeScansUsedUp) {
      return res.status(402).json({ error: FREE_TIER_EXHAUSTED_MESSAGE, code: "free_tier_exhausted" });
    }

    try {
      await validateNoSsrf(targetUrl);
    } catch (err) {
      return res.status(400).json({ error: `Invalid target: ${(err as Error).message}` });
    }

    const proofToken = randomBytes(16).toString("hex");
    const { data: scan, error } = await supabaseAdmin
      .from("scans")
      .insert({ owner: caller.ownerId, target_url: targetUrl, status: "pending", proof_token: proofToken, owner_verified: false })
      .select("id")
      .single();

    if (error || !scan) return respondInternalError(res, "run-scan", error, { publicMessage: "Failed to create scan" });

    return res.status(200).json({
      scanId: scan.id,
      status: "awaiting_verification",
      proofToken,
      verifyInstructions:
        "Preferred: POST to /api/verify-ownership with action=start for this targetUrl, add the DNS TXT " +
        "record or file it gives you, then action=check. " +
        (allowDevTokenVerification
          ? "Dev path: resubmit this request with scanId and an X-Scan-Token header set to proofToken."
          : "There is no dev-token shortcut on this deployment — domain verification is required."),
    });
  }

  // --- Step 2: verify ownership, then actually run the scan -------------
  const { data: scan, error: fetchError } = await supabaseAdmin
    .from("scans")
    .select("id, owner, target_url, proof_token, status, progress, started_at")
    .eq("id", scanId)
    .maybeSingle();

  if (fetchError) return respondInternalError(res, "run-scan", fetchError, { publicMessage: "Could not read the scan. Try again." });
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  if (scan.owner !== caller.ownerId) return res.status(403).json({ error: "You do not own this scan" });

  // Idempotent replay: the dashboard polls this same endpoint while a scan is
  // queued/running, so a scan that already finished (or already failed)
  // shouldn't be re-verified or re-queued just because step 2 was called
  // again — and a scan that's mid-flight must return its current status
  // without inserting a second scan_jobs row for it.
  if (scan.status === "completed") {
    const { data: existingResult, error: resultError } = await supabaseAdmin
      .from("scan_results")
      .select("score, summary")
      .eq("scan_id", scanId)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();
    if (resultError) return respondInternalError(res, "run-scan", resultError, { publicMessage: "Could not read the result. Try again." });
    return res.status(200).json({
      ok: true,
      scanId,
      status: "completed",
      score: existingResult?.score ?? null,
      summary: existingResult?.summary ?? null,
    });
  }

  if (scan.status === "failed") {
    // scan_jobs.failure_code (migration 108) says why, and customerFailureText()
    // puts it in plain words. last_error is raw internal text, for admins only.
    // Most recent job row wins in case a scan had more than one.
    const { data: job } = await supabaseAdmin
      .from("scan_jobs")
      .select("failure_code")
      .eq("scan_id", scanId)
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    return res.status(200).json({
      ok: false,
      scanId,
      status: "failed",
      error: customerFailureText(job?.failure_code),
    });
  }

  if (scan.status === "queued" || scan.status === "running") {
    return res.status(202).json({
      ok: true,
      scanId,
      status: scan.status,
      progress: (scan as Record<string, unknown>).progress ?? null,
      started_at: (scan as Record<string, unknown>).started_at ?? null,
    });
  }

  // scan.status === "pending" — first time step 2 has been reached for this
  // scan, so this is the only branch that verifies ownership and enqueues.
  if (!(await isOwnershipVerified(scan.owner, scan.target_url, scan.proof_token, req))) {
    return res.status(401).json({
      error: await refusalText(supabaseAdmin, scan.owner, scan.target_url, "This domain hasn't been verified yet — verify it under Dashboard → Assets, then run your scan again."),
      code: "domain_not_verified",
    });
  }

  try {
    await validateNoSsrf(scan.target_url);
  } catch (err) {
    await supabaseAdmin.from("scans").update({ status: "failed" }).eq("id", scanId);
    return res.status(400).json({ error: `SSRF check failed: ${(err as Error).message}` });
  }

  // Claim the pending → queued transition atomically: only the request whose
  // conditional update actually changes the row goes on to enqueue. Two
  // step-2 calls racing on the same pending scan (a double click, or a second
  // click that the in-flight dedupe above handed the same scan) used to both
  // insert a scan_jobs row, so the scan ran twice and left two scan_results
  // rows — which broke every "the result for this scan" read with
  // "JSON object requested, multiple (or no) rows returned".
  const { data: claimed, error: claimError } = await supabaseAdmin
    .from("scans")
    .update({ status: "queued", owner_verified: true })
    .eq("id", scanId)
    .eq("status", "pending")
    .select("id");
  // A failed claim is an error, not "someone else claimed it": answering
  // "queued" here left every scan pending forever, with nothing enqueued,
  // while scans.status rejected 'queued' (fixed by migration 050).
  if (claimError) {
    return respondInternalError(res, "run-scan", claimError, { publicMessage: "Couldn't queue the scan.", extra: { code: "queue_failed" } });
  }
  if (!claimed?.length) {
    return res.status(202).json({ ok: true, scanId, status: "queued" });
  }

  // Enqueue rather than call executeScan() directly — see
  // .github/workflows/on-demand-scan.yml's header comment for why running
  // the check suite synchronously inside this HTTP request isn't safe on
  // Azure Static Web Apps' Free SKU. scan_id is pre-set so
  // run-queued-scan-jobs.ts reuses this row and stays passive-only, rather
  // than creating a second scans row the way scheduled jobs do.
  const { error: jobError } = await supabaseAdmin.from("scan_jobs").insert({
    owner: scan.owner,
    target_url: scan.target_url,
    scan_id: scanId,
    // Said here as well: deleting the scan before it runs clears scan_id, and a
    // job with neither runs as a scheduled scan, with every tool.
    scan_profile: "safe",
    status: "pending",
  });
  if (jobError) {
    await supabaseAdmin.from("scans").update({ status: "failed" }).eq("id", scanId);
    return respondInternalError(res, "run-scan", jobError, { publicMessage: "Failed to queue scan." });
  }

  // Awaited so the dispatch call isn't cut off by the function returning —
  // but it never throws or blocks the response beyond its own 6s timeout,
  // see triggerOnDemandWorkflow's doc comment.
  const dispatched = await triggerOnDemandWorkflow();

  return res.status(202).json({
    ok: true,
    scanId,
    status: "queued",
    message: dispatched
      ? "Scan queued — a runner is spinning up, usually takes under a minute."
      : "Scan queued — it will be picked up by the next scheduled run.",
  });
}
