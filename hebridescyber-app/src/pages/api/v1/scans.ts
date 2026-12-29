// Public REST API — POST /api/v1/scans (run a scan), GET /api/v1/scans (list).
//
// Was fully synchronous — one call ran the whole check suite inline and
// returned the finished report. That shared the same failure mode the
// dashboard's "Run scan" button hit in production: Azure Static Web Apps'
// Free-tier managed Functions have an execution ceiling this route could
// exceed on a slow-to-check site, killing the request with a proxy error
// before any JSON was ever returned (`az staticwebapp functions show`
// refuses to even run on Free SKU, which is the strongest signal available
// that this ceiling is real and not app-configurable).
//
// Now queues via the same scan_jobs path run-scan.ts uses (see that file and
// .github/workflows/on-demand-scan.yml) and returns 202 immediately. This is
// a breaking change for existing integrations that expected the full report
// in one call — docs/API.md and action/index.js are updated accordingly, and
// callers now poll GET /api/v1/scans/{id} (already returns a pending shape
// with `status`, see pendingScanReport in scanReport.ts — needed no changes)
// or use webhooks, which were already the documented "don't poll" option.
import { refusalText } from "@/lib/assetRegister/ownershipStore";
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { validateNoSsrf, hostnameFromUrl, isDomainVerified } from "@/lib/ownership";
import { checkRateLimit } from "@/lib/rateLimit";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { isFreeTierExhausted, FREE_TIER_EXHAUSTED_MESSAGE } from "@/lib/freeTier";
import { triggerOnDemandWorkflow } from "@/lib/onDemandScanTrigger";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";
import { withIdempotency, type Answer } from "@/lib/idempotency";

const createScanSchema = z.object({
  target_url: z.string().url("target_url must be a valid URL"),
});

export const config = { api: { bodyParser: { sizeLimit: "1mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const caller = await requireApiScope(req, res, req.method === "POST" ? "scans:write" : "scans:read");
  if (!caller) return;

  if (req.method === "GET") return listScans(req, res, caller.ownerId);
  if (req.method === "POST") return createScan(req, res, caller.ownerId);
  return res.status(405).json({ error: "Method not allowed" });
}

async function listScans(req: NextApiRequest, res: NextApiResponse, ownerId: string) {
  const limit = Math.min(Math.max(Math.trunc(Number(req.query.limit)) || 20, 1), 100);
  const after = req.query.cursor === undefined ? null : readCursor(req.query.cursor);
  if (after === undefined) return res.status(400).json({ error: "cursor isn't one we gave you. Use next_cursor from the page before, or leave it out to start again." });
  const targetUrl = typeof req.query.target_url === "string" ? req.query.target_url : null;

  let query = supabaseAdmin
    .from("scans")
    .select("id, target_url, status, created_at, scan_results(score, summary)")
    .eq("owner", ownerId)
    .order("created_at", { ascending: false })
    .order("id", { ascending: false })
    // One more than asked for, to know whether there is a next page.
    .limit(limit + 1);

  if (after) query = query.or(`created_at.lt."${after.createdAt}",and(created_at.eq."${after.createdAt}",id.lt.${after.id})`);
  if (targetUrl) query = query.eq("target_url", targetUrl);

  const { data, error } = await query;
  if (error) return respondInternalError(res, "v1/scans", error);

  const rows = (data ?? []) as Array<Record<string, unknown>>;
  const scans = rows.slice(0, limit).map((s: Record<string, unknown>) => {
    const nested = s.scan_results as { score?: number | null; summary?: string | null }[] | null;
    return {
      scan_id: s.id,
      target_url: s.target_url,
      status: s.status,
      created_at: s.created_at,
      score: nested?.[0]?.score ?? null,
      summary: nested?.[0]?.summary ?? null,
    };
  });

  const last = rows.length > limit ? rows[limit - 1] : null;
  return res.status(200).json({ scans, count: scans.length, next_cursor: last ? makeCursor(last.created_at as string, last.id as string) : null });
}

// A cursor is the last scan of a page: its time and id. A position by number
// would repeat a scan whenever a new one arrived between two pages.
const makeCursor = (createdAt: string, id: string) => Buffer.from(`${createdAt}|${id}`, "utf8").toString("base64url");

/** undefined when it isn't one of ours. Both parts go into a database filter, so their shape is checked in full. */
function readCursor(value: string | string[]): { createdAt: string; id: string } | undefined {
  if (typeof value !== "string" || value.length > 200) return undefined;
  const m = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d))\|([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/.exec(Buffer.from(value, "base64url").toString("utf8"));
  return m && !Number.isNaN(Date.parse(m[1])) ? { createdAt: m[1], id: m[2] } : undefined;
}

async function createScan(req: NextApiRequest, res: NextApiResponse, ownerId: string) {
  const parsed = parseBody(createScanSchema, req.body, res);
  if (!parsed) return;
  const targetUrl = parsed.target_url;

  const limit = await checkRateLimit(ownerId);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds ?? 60));
    return res.status(429).json({ error: "Rate limit exceeded", retry_after_seconds: limit.retryAfterSeconds });
  }

  // After the checks above, so a retry is held to them too. The free scan limit
  // is inside: it is about starting another scan, and a retry of the last free
  // one must get its answer back. The answer has no proof token or other secret
  // in it, and the URL isn't stored: it can carry one of the customer's own.
  return withIdempotency(
    supabaseAdmin,
    req,
    res,
    { ownerId, route: "/api/v1/scans", store: ["scan_id", "status", "deduped", "message"], fromRequest: { target_url: targetUrl } },
    () => startScan(res, ownerId, targetUrl),
  );
}

/** Starts the scan and returns the answer to send, or null once an error has been sent. */
async function startScan(res: NextApiResponse, ownerId: string, targetUrl: string): Promise<Answer | null> {
  let freeScansUsedUp: boolean;
  try {
    freeScansUsedUp = await isFreeTierExhausted(supabaseAdmin, ownerId);
  } catch (err) {
    respondInternalError(res, "v1/scans", err as Error, { publicMessage: "Could not check your plan. Try again." });
    return null;
  }
  if (freeScansUsedUp) {
    res.status(402).json({ error: FREE_TIER_EXHAUSTED_MESSAGE, code: "free_tier_exhausted" });
    return null;
  }

  try {
    await validateNoSsrf(targetUrl);
  } catch (err) {
    res.status(400).json({ error: `Invalid target: ${(err as Error).message}` });
    return null;
  }

  // Ownership must already be verified — see the file header for why the
  // interactive proof-token path isn't available to API callers. (Admins
  // bypass this — see isDomainVerified.)
  let domain: string;
  try {
    domain = hostnameFromUrl(targetUrl);
  } catch {
    res.status(400).json({ error: "Could not parse hostname from target_url" });
    return null;
  }

  if (!(await isDomainVerified(supabaseAdmin, ownerId, targetUrl))) {
    res.status(403).json({
      error: await refusalText(supabaseAdmin, ownerId, targetUrl, `Domain "${domain}" is not verified for this account. Verify it in the dashboard before scanning it via the API.`),
      domain,
    });
    return null;
  }

  // Dedupe: return an in-flight scan for the same target rather than stacking
  // a duplicate — a CI job that retries POST /api/v1/scans, or a loop, should
  // not create a pile of identical scans. Matches run-scan.ts's guard.
  const inflightSince = new Date(Date.now() - 30 * 60 * 1000).toISOString();
  const { data: inflight, error: inflightError } = await supabaseAdmin
    .from("scans")
    .select("id, status")
    .eq("owner", ownerId)
    .eq("target_url", targetUrl)
    .in("status", ["queued", "running"])
    .gt("created_at", inflightSince)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (inflightError) {
    respondInternalError(res, "v1/scans", inflightError, { publicMessage: "Could not check for a scan already running. Try again." });
    return null;
  }
  if (inflight) {
    return {
      status: 202,
      body: {
        scan_id: inflight.id,
        target_url: targetUrl,
        status: inflight.status,
        deduped: true,
        message: "A scan for this URL is already in progress — returning it. Poll GET /api/v1/scans/{id} or register a webhook for scan.completed.",
      },
    };
  }

  const { data: scan, error: createErr } = await supabaseAdmin
    .from("scans")
    .insert({ owner: ownerId, target_url: targetUrl, status: "queued", owner_verified: true })
    .select("id")
    .single();

  if (createErr || !scan) {
    respondInternalError(res, "v1/scans", createErr, { publicMessage: "Failed to create scan" });
    return null;
  }

  // Enqueue rather than call executeScan() directly — see this file's header
  // comment. scan_id is pre-set so run-queued-scan-jobs.ts reuses this row
  // and stays passive-only (same as every other on-demand path), rather than
  // creating a second scans row and running the active-scanning tool suite
  // the way scheduled jobs do.
  const { error: jobError } = await supabaseAdmin.from("scan_jobs").insert({
    owner: ownerId,
    target_url: targetUrl,
    scan_id: scan.id,
    // Said here as well: deleting the scan before it runs clears scan_id, and a
    // job with neither runs as a scheduled scan, with every tool.
    scan_profile: "safe",
    status: "pending",
  });
  if (jobError) {
    await supabaseAdmin.from("scans").update({ status: "failed" }).eq("id", scan.id);
    respondInternalError(res, "v1/scans", jobError, { publicMessage: "Failed to queue scan." });
    return null;
  }

  // Awaited so the dispatch call isn't cut off by the function returning —
  // never throws or blocks beyond its own 6s timeout, see
  // triggerOnDemandWorkflow's doc comment.
  await triggerOnDemandWorkflow();

  return {
    status: 202,
    body: {
      scan_id: scan.id,
      target_url: targetUrl,
      status: "queued",
      message: "Scan queued — usually completes within a few minutes. Poll GET /api/v1/scans/{id} or register a webhook for scan.completed.",
    },
  };
}
