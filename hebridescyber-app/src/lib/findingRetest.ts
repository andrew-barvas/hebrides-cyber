// "Check it's fixed" on one finding (E-30): what a retest runs, and what its
// result proves. Pure, so each rule is testable without a database.
//
// A retest is one of three sizes, the smallest that can give an honest answer:
//   - a basic check's finding: a quick scan of the site;
//   - a finding one deep tool can answer alone (recheckTools): only that tool,
//     run by findingRecheck.ts;
//   - any other deep finding: the site's own full scan.
import type { LeftOutResult } from "./checkGaps";
import { canDetectFromResults, extendedToolOf } from "./findingLifecycle";
import { findingCheckIds } from "./findingConsolidation";
import { customTemplateOf } from "./extendedToolCheckIds";
import { enablesOffensiveTools, isNonIntrusiveProfile, needsActiveTesting, resolveToolConfig, type ExtendedToolName, type ScanProfile } from "./scanProfiles";
import { isWithinScanWindow, type ScanWindow } from "./scanWindows";
import type { Finding } from "./scanners";

export type RetestTarget = {
  scan_profile: string | null;
  scan_window_start: string | null;
  scan_window_end: string | null;
  scan_window_tz: string | null;
};
export type RetestBundle = { base_profile: string; tool_overrides: Partial<Record<ExtendedToolName, boolean>> } | null;

/**
 * Why a deep check's finding can't be rechecked by running the site's own
 * scheduled scan now, or null when it can. That scan is the only way: it runs
 * exactly what the customer chose for the site, nothing more.
 */
export function fullRetestRefusal(checkId: string, target: RetestTarget | null, bundle: RetestBundle, now: Date): string | null {
  if (!target) return "Deep checks only run on monitored sites. Add this site under Assets first.";
  const profile = (bundle?.base_profile ?? target.scan_profile ?? "full") as ScanProfile;
  const overrides = bundle?.tool_overrides;
  // An authorised testing run isn't started from a button on a finding.
  if (enablesOffensiveTools(profile, overrides)) return "This site is set to authorised testing, so its findings are rechecked as part of that work.";
  const tool = extendedToolOf(checkId);
  // A non-intrusive profile keeps nuclei but never runs the customer's own checks (scanExecution.ts).
  const own = customTemplateOf(checkId) !== null;
  if ((own || tool) && needsActiveTesting(own ? null : tool, profile, overrides)) return "This finding needs active testing, which is switched off at the moment, so it can't be rechecked yet.";
  const ownCheckOff = own && isNonIntrusiveProfile(profile);
  if (!tool || ownCheckOff || !resolveToolConfig(profile, overrides)[tool]) return "This site's scan profile no longer runs the check that found this. Change the profile under Assets to recheck it.";
  const window: ScanWindow = { startTime: target.scan_window_start, endTime: target.scan_window_end, timezone: target.scan_window_tz ?? "UTC" };
  if (!isWithinScanWindow(window, now)) {
    return `This site may only be scanned between ${window.startTime?.slice(0, 5)} and ${window.endTime?.slice(0, 5)} (${window.timezone}). Try again then.`;
  }
  return null;
}

export type RetestOutcome = "still_present" | "fixed" | "not_checked";

/** What a finished scan says about one finding. A check that didn't run proves nothing: it is never "fixed". */
export function retestOutcome(checkId: string, results: { findings?: Finding[] } & Record<string, unknown>): RetestOutcome {
  if ((results.findings ?? []).some((f) => findingCheckIds(f).includes(checkId))) return "still_present";
  return canDetectFromResults(results)({ checkId }) ? "fixed" : "not_checked";
}

/**
 * Deep tools that give the same answer alone as in a full scan: each looks at
 * the site, or its linked repository, for itself. Left out on purpose: tools that
 * work from what other tools or the crawl found (httpx, metadataLeak, katana…),
 * the ones that sign in (a recheck has no sign-in),
 * the ones that read a connected account and not the site (cloud, Microsoft 365,
 * Google Workspace), and everything that is only for authorised testing.
 */
const RECHECK_ALONE: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>([
  "nuclei",
  "zap",
  "sqlmap",
  "commix",
  "dalfox",
  "nmap",
  "networkExposure",
  "deepTls",
  "wpscan",
  "cmsmap",
  "kiterunner",
  "arjun",
  "sessionCheck",
  "jwtAnalysis",
  "apiSpecInjection",
  "badsecrets",
  "secretScan",
  "dependencyManifest",
  "dockerBaseImage",
  "trivyImage",
  "trivyConfig",
  "sast",
  "workflowSecurity",
  "scorecard",
]);

/** Written from the crawl, under a tool's name (redirectOnlyTarget.ts). */
const NOT_FROM_ITS_TOOL: ReadonlySet<string> = new Set(["zap.redirect-only-target"]);

/**
 * The tools that can recheck a finding on their own, or null when only a scan
 * of the site can. `checkIds` is the finding's own id and those of anything else
 * that reported the same problem: all of them have to stop seeing it.
 */
export function recheckTools(checkIds: readonly string[]): ExtendedToolName[] | null {
  const tools = new Set<ExtendedToolName>();
  for (const id of checkIds) {
    const tool = extendedToolOf(id);
    if (!tool || !RECHECK_ALONE.has(tool) || NOT_FROM_ITS_TOOL.has(id)) return null;
    tools.add(tool);
  }
  return tools.size > 0 ? [...tools] : null;
}

/** How big a recheck is: a quick scan, only the tools that found it, or a full scan of the site. */
export type RecheckBy = "quick" | "tool" | "full";
export function recheckBy(checkIds: readonly string[]): RecheckBy {
  if (!checkIds[0] || !extendedToolOf(checkIds[0])) return "quick";
  return recheckTools(checkIds) ? "tool" : "full";
}

/** recheckTools, kept to what the site's own profile runs. Empty when it runs none of them. */
export function toolsForRecheck(checkIds: readonly string[], profile: ScanProfile, overrides?: Partial<Record<ExtendedToolName, boolean>>): ExtendedToolName[] {
  const allowed = resolveToolConfig(profile, overrides);
  return (recheckTools(checkIds) ?? []).filter((t) => allowed[t]);
}

/**
 * What a recheck's own results say. Fixed only when every tool that reported it
 * finished and none saw it. `lastSeenAt`: when a scan last saw it, which decides
 * whether a passive run could have (ACTIVE_TESTING_OFF_SINCE), and one that keeps
 * away from some pages (leftOut.ts).
 */
export function recheckOutcome(checkIds: readonly string[], results: { findings?: Finding[]; extended: Record<string, unknown>; leftOut?: LeftOutResult }, lastSeenAt?: string | null): RetestOutcome {
  const seen = new Set((results.findings ?? []).flatMap(findingCheckIds));
  if (checkIds.some((id) => seen.has(id))) return "still_present";
  const canDetect = canDetectFromResults(results);
  return checkIds.length > 0 && checkIds.every((checkId) => canDetect({ checkId, lastSeenAt })) ? "fixed" : "not_checked";
}
