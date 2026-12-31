// Single source of truth for "can this finding be re-verified by an
// on-demand scan?" — imported by both src/pages/api/scans/[id]/retest-finding.ts
// (which queues the site's full scheduled scan for one that can't) and
// src/components/ScanReportView.tsx (which says so on the button) so the two
// never drift apart.
//
// The on-demand scan path (any "Scan now" click, including a retest) always
// resolves to the "safe" scan profile — see src/scripts/run-queued-scan-jobs.ts's
// resolveScanConfig() and src/lib/scanProfiles.ts — which runs none of the
// extended tools listed below. A finding whose checkId module prefix
// belongs to one of these tools can therefore never be genuinely
// re-verified by an on-demand rescan: retesting it anyway would silently
// report "fixed" just because the tool that found it never ran again.
// Getting this list wrong in either direction is a real correctness bug,
// not just a missing feature — see docs/ENHANCEMENTS.md E-30. Keep this in
// sync with src/lib/scanProfiles.ts's EXTENDED_TOOL_NAMES (that list is the
// TS identifier per tool; this one is each tool's checkId prefix).
export const EXTENDED_TOOL_PREFIXES = [
  "nuclei",
  "zap",
  "sqlmap",
  "xsser", // retired tool: kept so a finding it once stored is never treated as re-verifiable by an on-demand rescan
  "commix",
  "dalfox",
  "nmap",
  "subdomains",
  "deep-tls",
  "secretScan",
  "dependency-manifest",
  "docker-base-image",
  "trivy-image",
  "trivy-config",
  "sast",
  "workflow-security",
  "auth-check",
  "api-signed-in",
  "whatwaf",
  "wpscan",
  "cmsmap",
  "photon",
  "gospider",
  "zapAjaxSpider",
  "metadataLeak",
  "kiterunner",
  "arjun",
  "sessionCheck",
  "jwt-analysis",
  "cloudPosture",
  "m365",
  "workspace",
  "scorecard",
  "http-probe",
  "content-discovery",
  "credential-spray",
  "strix",
  "cairn",
  "badsecrets",
  "katana",
  "network-exposure",
  "prowler",
] as const;

// Extended-tool checks whose namespace is shared with a base check, so the
// prefix alone can't tell them apart. The apiSpecInjection tool and the base
// suite's passive API-spec check both emit "api-spec.*"; only these come
// from the injection tool (scanners/apiSpec.ts's checkApiSpecInjection). Without
// them, an on-demand scan's diff showed an API SQL injection as fixed.
export const EXTENDED_CHECK_BASES: ReadonlySet<string> = new Set(["api-spec.sqli", "api-spec.sqli-path", "api-spec.xss", "api-spec.schema-violation"]);

/**
 * A customer's own nuclei check (customChecks.ts) is "custom-nuclei:<template id>".
 * It has no "." to split on, and a template id may contain one, so it is matched
 * by this prefix and never through the list above.
 */
export const CUSTOM_CHECK_PREFIX = "custom-nuclei:";

/** The customer's template behind a finding, or null when it came from one of our own checks. */
export function customTemplateOf(checkId: string | undefined): string | null {
  return checkId?.startsWith(CUSTOM_CHECK_PREFIX) ? checkId.slice(CUSTOM_CHECK_PREFIX.length) : null;
}

export function isExtendedToolFinding(checkId: string | undefined): boolean {
  if (!checkId) return false;
  if (customTemplateOf(checkId) !== null) return true;
  // The signed-in crawl (crawl.auth.*) only runs in the extended suite; the anonymous crawl.* does not.
  if (checkId.startsWith("crawl.auth.")) return true;
  if (EXTENDED_CHECK_BASES.has(checkId.split(":")[0])) return true;
  return (EXTENDED_TOOL_PREFIXES as readonly string[]).includes(checkId.split(".")[0]);
}
