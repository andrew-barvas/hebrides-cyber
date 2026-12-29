// Builds the scan report payload shared by GET /api/v1/scans/{id} and the
// webhook fired on scan completion — one contract, whether a caller polls or
// gets pushed to, rather than two JSON shapes that can drift apart.
import type { SupabaseClient } from "@supabase/supabase-js";
import { readForSure } from "./saveForSure";
import { diffFindings } from "./findingsDiff";
import { computeCriticalPaths, type CriticalPath } from "./attackPathAnalysis";
import { canDetectFromResults, hostOf } from "./findingLifecycle";
import type { TriageIndex, TriageState } from "./findingTriage";
import type { Finding } from "./scanners";
import { confirmedProof } from "./proofEvidence";
import { recentRecheckRuns } from "./threatWatch/recheckRuns";
import { readEvidence, type FindingEvidence } from "./findingEvidence";
import { readScanThreatWatch, toApiThreatWatch, type ApiThreatWatch } from "./threatWatch/scanSnapshot";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

/** A finding's active triage (findingTriage.ts) as the API reports it. */
export type ApiFindingTriage = { state: TriageState; reason: string; expires_at: string | null; triaged_at: string };

export type ScanRow = { id: string; owner: string; target_url: string; status: string; created_at: string };
export type ScanResultRow = { results: { findings?: Finding[] } & Record<string, unknown>; summary: string | null; score: number | null; created_at: string };

export type ScanReport = {
  scan_id: string;
  target_url: string;
  status: string;
  created_at: string;
  completed_at?: string;
  score: number | null;
  summary?: string | null;
  /** The AI wrote the summary. Absent when it is our standard wording. */
  summary_by_ai?: true;
  counts?: Record<string, number>;
  compared_to_previous_scan?: boolean;
  new_finding_count?: number | null;
  fixed_finding_count?: number | null;
  findings: Array<{
    check_id: string | null;
    severity: string;
    title: string;
    detail: string;
    remediation: string | null;
    status: "new" | "unchanged" | null;
    // Real CVE ids, when known — populated for vulnerable-JS-library findings
    // only today. [] means "checked, none known"; omitted entirely from a
    // finding type that was never checked (see Finding.cveIds in scanners).
    cve_ids?: string[];
    // Other tools that reported this same issue, folded into this finding by
    // findingConsolidation.ts. Omitted when none did.
    corroborated_by?: Array<{ tool: string; check_id: string; title: string }>;
    /** Present only when a follow-up check reproduced the issue (proofOfExploit.ts). */
    proof_of_exploit?: { confirmed: true; evidence: string; validated_at: string | null };
    /** The redacted request/response behind the finding (findingEvidence.ts). Omitted when none was recorded. */
    evidence?: FindingEvidence;
    fix_difficulty?: string;
    estimated_fix_minutes?: number;
    // CISA KEV + FIRST EPSS for CVE-backed findings (scanners/threatIntel.ts).
    // Omitted when not looked up — absence is "unknown", not "not exploited".
    threat_intel?: {
      known_exploited: boolean;
      kev_cve_ids?: string[];
      ransomware?: boolean;
      epss?: number;
      epss_percentile?: number;
    };
    // The owner's active triage of this finding (accepted risk / false
    // positive / snooze), or null when there is none. Omitted entirely when
    // the report was built without triage — the public share link, which
    // must not expose an owner's reasons.
    triage?: ApiFindingTriage | null;
  }>;
  fixed_findings?: Array<{ check_id: string | null; severity: string; title: string }>;
  /**
   * Critical Path Analysis (docs/24-FEATURE-EXPANSION-SPEC.md #9) — computed
   * fresh from `findings` on every buildScanReport() call, same as
   * everything else in this type; never persisted separately. Omitted (not
   * an empty array) would be indistinguishable from "no chains found," so
   * this is always present, defaulting to [].
   */
  critical_paths: CriticalPath[];
  /**
   * Threat Watch (docs/THREAT-WATCH.md §5.6): the published threats this
   * scan's evidence matched when it finished, a point-in-time record. Omitted
   * for scans from before it, and while Threat Watch is switched off. Matches
   * are not findings and don't change the score; `related_finding_check_ids`
   * links one to a finding with the same CVE.
   */
  threat_watch?: ApiThreatWatch;
};

/**
 * Most recent completed scan of the same host, older than the given one.
 * Matches on hostname rather than exact target_url — target_url is stored raw
 * at scan-creation time, so protocol/trailing-slash/case differences would
 * otherwise hide a match between two scans of "the same" site. A Threat Watch
 * recheck is skipped: it ran a few checks only, so every other finding would
 * look new next to it.
 */
export async function findPreviousFindings(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  currentScanId: string,
  targetUrl: string,
  createdAt: string
): Promise<Finding[] | null> {
  let hostname: string;
  try {
    hostname = new URL(targetUrl).hostname.toLowerCase();
  } catch {
    return null;
  }

  // "No earlier scan" means nothing can be called new, so nobody is alerted: a
  // failed read must not say that. Throws when it can't be read.
  const candidates = await readForSure("the earlier scans", () =>
    supabaseAdmin
      .from("scans")
      .select("id, target_url, scan_results(results)")
      .eq("owner", ownerId)
      .eq("status", "completed")
      .neq("id", currentScanId)
      .lt("created_at", createdAt)
      // The host first: an account with many sites fills any limit with the others.
      .ilike("target_url", `%${hostname}%`)
      .order("created_at", { ascending: false })
      .limit(100)
  );

  const rechecks = (await recentRecheckRuns(supabaseAdmin, ownerId)).scanIds;
  for (const c of (candidates ?? []) as unknown as Array<{
    id: string;
    target_url: string;
    scan_results: { results: { findings?: Finding[] } }[];
  }>) {
    let host: string;
    try {
      host = new URL(c.target_url).hostname.toLowerCase();
    } catch {
      continue;
    }
    if (host !== hostname || rechecks.has(c.id)) continue;
    const prev = c.scan_results?.[0]?.results?.findings;
    if (prev) return prev;
  }

  return null;
}

/**
 * Assembles the full report for a scan that has results, tagging each
 * finding new/unchanged/null against `previousFindings` (null when there's no
 * earlier scan of this target to compare against — callers should treat that
 * as "can't tell what's new", not "nothing is new").
 *
 * With `triage` (the owner's active triage for this site), every finding
 * carries a `triage` field; without it the field is left out.
 */
export function buildScanReport(
  scan: ScanRow,
  result: ScanResultRow,
  previousFindings: Finding[] | null,
  triage?: TriageIndex
): ScanReport {
  const findings: Finding[] = result.results?.findings ?? [];
  const host = hostOf(scan.target_url) ?? "";
  const triageOf = (f: Finding): ApiFindingTriage | null => {
    const row = triage?.get(host, f.checkId);
    return row ? { state: row.state, reason: row.reason, expires_at: row.expires_at, triaged_at: row.updated_at } : null;
  };
  const diff = previousFindings ? diffFindings(findings, previousFindings, { canDetect: canDetectFromResults(result.results) }) : null;

  const statusByCheckId = new Map<string, "new" | "unchanged">();
  if (diff) {
    diff.added.forEach((f) => f.checkId && statusByCheckId.set(f.checkId, "new"));
    diff.unchanged.forEach((f) => f.checkId && statusByCheckId.set(f.checkId, "unchanged"));
  }

  const counts = findings.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] ?? 0) + 1;
    return acc;
  }, {});

  return {
    scan_id: scan.id,
    target_url: scan.target_url,
    status: scan.status,
    created_at: scan.created_at,
    completed_at: result.created_at,
    score: result.score,
    summary: result.summary,
    ...(result.results?.summary_by_ai === true ? { summary_by_ai: true as const } : {}),
    counts,
    compared_to_previous_scan: Boolean(diff),
    new_finding_count: diff ? diff.added.length : null,
    fixed_finding_count: diff ? diff.fixed.length : null,
    findings: findings.map((f) => ({
      check_id: f.checkId ?? null,
      severity: f.severity,
      title: f.title,
      detail: f.detail,
      remediation: f.remediation ?? null,
      status: f.checkId ? statusByCheckId.get(f.checkId) ?? null : null,
      cve_ids: f.cveIds,
      corroborated_by: f.corroboratedBy?.length
        ? f.corroboratedBy.map((c) => ({ tool: c.tool, check_id: c.checkId, title: c.title }))
        : undefined,
      evidence: readEvidence(f.evidence),
      fix_difficulty: f.fixDifficulty,
      estimated_fix_minutes: f.estimatedFixMinutes,
      threat_intel: f.threatIntel
        ? {
            known_exploited: f.threatIntel.knownExploited,
            kev_cve_ids: f.threatIntel.kevCveIds,
            ransomware: f.threatIntel.ransomware,
            epss: f.threatIntel.epss,
            epss_percentile: f.threatIntel.epssPercentile,
          }
        : undefined,
      ...(confirmedProof(f) ? { proof_of_exploit: { confirmed: true as const, evidence: confirmedProof(f)!.evidence, validated_at: confirmedProof(f)!.validatedAt ?? null } } : {}),
      ...(triage ? { triage: triageOf(f) } : {}),
    })),
    fixed_findings: diff
      ? diff.fixed.map((f) => ({ check_id: f.checkId ?? null, severity: f.severity, title: f.title }))
      : [],
    critical_paths: computeCriticalPaths(findings),
    ...threatWatchBlock(result.results?.threat_watch, findings),
  };
}

function threatWatchBlock(value: unknown, findings: Finding[]): { threat_watch?: ApiThreatWatch } {
  const tw = readScanThreatWatch(value);
  return tw && tw.status !== "off" ? { threat_watch: toApiThreatWatch(tw, findings, SITE_URL) } : {};
}

/** The minimal shape returned when a scan has no scan_results row yet. */
export function pendingScanReport(scan: ScanRow): ScanReport {
  return {
    scan_id: scan.id,
    target_url: scan.target_url,
    status: scan.status,
    created_at: scan.created_at,
    score: null,
    findings: [],
    critical_paths: [],
  };
}
