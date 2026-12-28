// The public Threat Watch API, /api/v1/threats (docs/THREAT-WATCH.md §7.1,
// §7.2, §14; documented in docs/API.md). Each route authenticates itself with
// authenticateApiScope (so the LIVE-1 coverage check sees it), then calls
// threatsApiGate: the scope (403 insufficient_scope), the per-account rate
// limit, the plan (API and SIEM are Agency and Lookout Assured) and the board
// kill switch. The flag (THREAT_WATCH_ENABLED) and the method come first, in
// threatsApiOpen.
//
// The shapes here are the API's: snake_case, and no raw evidence beyond what
// the dashboard shows.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { NextApiRequest, NextApiResponse } from "next";
import { respondAuthFailure, supabaseAdmin, type ApiCaller, type ScopedAuth } from "../apiAuth";
import { respondInternalError } from "../apiError";
import { planGate, type PlanTier } from "../planAccess";
import { checkRateLimit } from "../rateLimit";
import type { ThreatCard } from "./board";
import { readThreatSwitches, threatWatchEnabled } from "./config";
import type { ListedExposure } from "./exposureList";
import type { ExposureView, YourStatus } from "./exposures";
import { BOARD_PAUSED } from "./http";

/** API and SIEM (§14). */
export const THREAT_API_TIER: PlanTier = "agency";
export const THREAT_API_RATE_LIMIT = { max: 600, windowSeconds: 60 * 60 };
export const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,79}$/;
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function threatsApiOpen(req: NextApiRequest, res: NextApiResponse, methods: readonly string[]): boolean {
  if (!threatWatchEnabled()) {
    res.status(404).json({ error: "Not found" });
    return false;
  }
  if (!methods.includes(req.method ?? "")) {
    res.setHeader("Allow", methods.join(", "));
    res.status(405).json({ error: "Method not allowed" });
    return false;
  }
  return true;
}

export const THREATS_API_REFUSED = {
  error: "Could not check your plan. Try again.",
  plan: "The Threat Watch API is on the Agency and Lookout Assured plans.",
  paused: BOARD_PAUSED,
} as const;

/** Whether the account's plan has the Threat Watch API, and it is switched on. The assistant's tool (src/lib/assistant) asks the same. */
export async function threatsApiAccess(sb: SupabaseClient, ownerId: string): Promise<"ok" | keyof typeof THREATS_API_REFUSED> {
  const gate = await planGate(sb, ownerId, THREAT_API_TIER);
  if (gate !== "ok") return gate === "error" ? "error" : "plan";
  return (await readThreatSwitches(sb))?.has("threat_watch.board") ? "paused" : "ok";
}

export async function threatsApiGate(res: NextApiResponse, route: string, auth: ScopedAuth): Promise<ApiCaller | null> {
  if (!auth.ok) {
    respondAuthFailure(res, auth);
    return null;
  }
  const caller = auth.caller;
  const limit = await checkRateLimit(caller.ownerId, "threats-api", THREAT_API_RATE_LIMIT);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    res.status(429).json({ error: "Too many requests. Try again later.", code: "rate_limited" });
    return null;
  }
  const access = await threatsApiAccess(supabaseAdmin, caller.ownerId);
  if (access === "error") {
    respondInternalError(res, route, { message: "plan lookup failed" }, { publicMessage: THREATS_API_REFUSED.error });
    return null;
  }
  if (access === "plan") {
    res.status(403).json({ error: THREATS_API_REFUSED.plan, code: "plan_required" });
    return null;
  }
  if (access === "paused") {
    res.status(503).json({ error: THREATS_API_REFUSED.paused, code: "paused" });
    return null;
  }
  res.setHeader("Cache-Control", "private, no-store");
  return caller;
}

// ---- Cursor over the threat list ----------------------------------------------------------

export const THREAT_PAGE_MAX = 100;

export function encodeOffset(offset: number): string {
  return Buffer.from(`o:${offset}`, "utf8").toString("base64url");
}

export function decodeOffset(cursor: string): number | null {
  if (!/^[A-Za-z0-9_-]{1,40}$/.test(cursor)) return null;
  const m = /^o:(\d{1,6})$/.exec(Buffer.from(cursor, "base64url").toString("utf8"));
  return m ? Number(m[1]) : null;
}

/** A limit query parameter: 1–100, default 50; null when it isn't a number. */
export function readLimit(value: unknown, fallback = 50): number | null {
  if (value === undefined || value === "") return fallback;
  if (typeof value !== "string" || !/^\d{1,3}$/.test(value)) return null;
  const n = Number(value);
  return n >= 1 && n <= THREAT_PAGE_MAX ? n : null;
}

// ---- Shapes -----------------------------------------------------------------------------

export function apiYourStatus(s: YourStatus | null | undefined) {
  if (!s) return null;
  return { exposed: s.exposed, possibly_exposed: s.possibly, not_seen: s.notSeen, couldnt_check: s.error, fixed: s.fixed, check_failed: s.checkFailed, updated_at: s.updatedAt };
}

export function apiThreatSummary(t: ThreatCard) {
  return {
    slug: t.slug,
    name: t.name,
    severity: t.severity,
    summary: t.summary,
    kev: t.cves.some((c) => c.kevDateAdded !== null),
    cves: t.cves.map((c) => c.cveId),
    version: t.version,
    published_at: t.publishedAt,
    version_published_at: t.versionPublishedAt,
    checks: t.checks,
    your_status: apiYourStatus(t.yourStatus),
    affects_you: Boolean(t.yourStatus && t.yourStatus.exposed + t.yourStatus.possibly > 0),
  };
}

export function apiThreatDetail(t: ThreatCard) {
  return {
    ...apiThreatSummary(t),
    affected: t.affectedText,
    fix: t.fixText,
    mitigation: t.mitigationText,
    disclosed_at: t.disclosedAt,
    cves: t.cves.map((c) => ({
      cve_id: c.cveId,
      kev_date_added: c.kevDateAdded,
      kev_ransomware: c.kevRansomware,
      epss: c.epss,
      epss_percentile: c.epssPercentile,
      public_exploit: c.publicExploit,
    })),
    guidance: {
      fix: t.guidance.fix.map((g) => ({ text: g.text, link_url: g.linkUrl })),
      after_patch: t.guidance.afterPatch.map((g) => ({ text: g.text, link_url: g.linkUrl })),
    },
    sources: t.sources.map((s) => ({ kind: s.kind, url: s.url, title: s.title, retrieved_at: s.retrievedAt })),
  };
}

export function apiExposure(v: ExposureView) {
  return {
    id: v.id,
    asset: { kind: v.asset.kind, label: v.asset.label },
    verdict: v.verdict,
    confidence: v.confidence,
    reason: v.reason,
    reason_text: v.reasonText,
    confidence_text: v.confidenceText,
    caveat: v.caveat,
    evidence: {
      source: v.evidence.source,
      observed: v.evidence.observed,
      rule_id: v.evidence.ruleId,
      catalogue_version: v.evidence.catalogueVersion,
      observed_at: v.evidence.observedAt,
    },
    status: v.status,
    first_seen_at: v.firstSeenAt,
    last_checked_at: v.lastCheckedAt,
    last_changed_at: v.lastChangedAt,
    check_error: v.checkError,
  };
}

/** A row of GET /api/v1/threats/exposures: the same fields as one threat's list, and what that list leaves to the threat. */
export function apiListedExposure(v: ListedExposure) {
  return {
    ...apiExposure(v),
    threat: v.threat,
    /** The finding workflow's word, which the status filter takes. `status` is the exact one. */
    workflow_status: v.workStatus,
    mitigated: v.mitigated,
    priority: v.priority.score,
    priority_reason: v.priority.reason,
    assignee: v.assignee,
    due_at: v.dueAt,
    overdue: v.overdue,
    criticality: v.context.criticality,
    environment: v.context.environment,
    tags: v.context.tags.map((t) => t.name),
  };
}
