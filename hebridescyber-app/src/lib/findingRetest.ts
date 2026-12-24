// "Check it's fixed" on one finding (E-30): what a retest runs, and what its
// result proves. Pure, so each rule is testable without a database.
import { canDetectFromResults, extendedToolOf } from "./findingLifecycle";
import { findingCheckIds } from "./findingConsolidation";
import { enablesOffensiveTools, resolveToolConfig, type ExtendedToolName, type ScanProfile } from "./scanProfiles";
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
  if (!tool || !resolveToolConfig(profile, overrides)[tool]) return "This site's scan profile no longer runs the check that found this. Change the profile under Assets to recheck it.";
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
