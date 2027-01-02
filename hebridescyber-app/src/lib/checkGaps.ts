// Which checks in a stored scan didn't finish, in plain words. Finding nothing
// in a check that failed isn't a clean result, so the scan page, the executive
// PDF and the Lookout report all say so from here. Pure, client-safe.
//
// A deep check that is only "not_configured" isn't listed: a scan profile that
// leaves it out stores the same thing (runExtendedTools), and every scan would
// then list a page of checks nobody asked for.
import { signedInCrawlStatus } from "./signedInCrawlStatus";
import type { ExtendedToolName } from "./scanProfiles";

export type CheckGapStatus = "error" | "partial" | "not_configured" | "paused" | "speed_limit" | "left_out";
export type CheckGap = { key: string; name: string; status: CheckGapStatus };

export const GAP_WORDS: Record<CheckGapStatus, string> = { error: "could not complete", partial: "completed only in part", not_configured: "was not available", paused: "paused while active testing is switched off", speed_limit: "was not run, to keep to the agreed speed limit", left_out: "was not run, because it can't keep to your list of pages never to visit" };

const BASE_NAMES: Record<string, string> = {
  tls: "Certificate and encryption",
  headers: "Browser security headers",
  dns: "DNS and email protection",
  exposure: "Exposed files",
  directoryListing: "Open folder listings",
  cloudMisconfig: "Public cloud storage",
  fingerprint: "Software versions",
  ports: "Open ports",
  playwright: "Browser checks",
  recon: "Subdomains and public records",
  webapp: "Web application checks",
  safeBrowsing: "Google Safe Browsing",
  waybackDiscovery: "Archived pages",
  hibp: "Data breaches",
  wpVulnDb: "WordPress plugin flaws",
  softwareCveDb: "Known software flaws",
  businessLogic: "Business logic checks",
  apiSpec: "API description checks",
  takeover: "Subdomain takeover",
  domainRegistration: "Domain registration",
  endOfLife: "Out-of-support software",
  subdomainCerts: "Subdomain certificates",
  scriptInventory: "Third-party scripts",
  cookieConsent: "Cookie consent",
  crawl: "Site crawl",
  backendExposure: "Exposed back-end services",
  jsSecrets: "Secrets in page scripts",
  graphql: "GraphQL",
  aiTools: "AI tools open to the internet",
  // Only in older stored scans: the base suite no longer starts ZAP.
  zap: "Web application scan",
  threat_watch: "Threat Watch matching",
};
/** A check added without a name here: never show the stored key. */
const UNNAMED = "Another check";
/** Nothing is missing when these are off: the customer hasn't connected anything for them to read. */
const OPTIONAL = new Set(["apiSpec", "zap"]);

const DEEP_NAMES: Record<ExtendedToolName | "customNuclei", string> = {
  customNuclei: "Your own checks",
  nuclei: "Known-flaw templates",
  zap: "Web application scan",
  sqlmap: "Database injection check",
  commix: "Command injection check",
  dalfox: "Cross-site scripting check",
  nmap: "Network services",
  subdomains: "Subdomain discovery",
  deepTls: "Detailed encryption check",
  secretScan: "Secrets in your code",
  dependencyManifest: "Code dependencies",
  dockerBaseImage: "Container base image",
  trivyImage: "Container image",
  trivyConfig: "Infrastructure files",
  sast: "Source code review",
  workflowSecurity: "Build workflow security",
  scorecard: "Repository security practices",
  authCheck: "Signed-in checks",
  whatwaf: "Web firewall detection",
  wpscan: "WordPress checks",
  cmsmap: "Website platform checks",
  photon: "Link discovery",
  gospider: "Page discovery",
  zapAjaxSpider: "Script-driven page discovery",
  metadataLeak: "Details left in documents",
  kiterunner: "API route discovery",
  arjun: "Hidden parameter discovery",
  sessionCheck: "Session handling",
  jwtAnalysis: "Sign-in token checks",
  cloudPosture: "Cloud account settings",
  m365: "Microsoft 365 settings",
  workspace: "Google Workspace settings",
  httpx: "Live host check",
  contentDiscovery: "Unlinked page discovery",
  credentialSpray: "Default password check",
  strix: "Automated web testing",
  cairn: "Automated web testing",
  apiSpecInjection: "API input checks",
  apiSignedIn: "Signed-in API checks",
  badsecrets: "Known default keys",
  katana: "Extra page checks",
  networkExposure: "Services open to the internet",
  prowler: "Cloud account benchmark",
};

const statusOf = (v: unknown): unknown => (v && typeof v === "object" ? (v as { status?: unknown }).status : undefined);
const incomplete = (v: unknown): boolean => {
  const ids = v && typeof v === "object" ? (v as { incompleteChecks?: unknown }).incompleteChecks : undefined;
  return Array.isArray(ids) && ids.length > 0;
};

/** What a run held to an agreed speed limit (pace.ts) stores in its results: which checks it left out because they can't keep to it. */
export type SpeedLimitResult = { perSecond: number; engagementId: string; notRun: string[] };

export function speedLimitOf(results: Record<string, unknown> | null | undefined): SpeedLimitResult | null {
  const v = (results?.extended as { speedLimit?: SpeedLimitResult } | null | undefined)?.speedLimit;
  return v && Array.isArray(v.notRun) ? v : null;
}

/** What a scan held to a list of pages never to visit (leftOut.ts) stores: the list, and the checks that can't keep to one. */
export type LeftOutResult = { status: "checked"; paths: string[]; notRun: string[]; since?: string | null };

export function leftOutOf(results: Record<string, unknown> | null | undefined): LeftOutResult | null {
  const v = results?.leftOut as LeftOutResult | null | undefined;
  return v && Array.isArray(v.paths) && Array.isArray(v.notRun) ? v : null;
}

/** A check's name in plain words, from its key in the results. */
export const checkName = (key: string): string => DEEP_NAMES[key as ExtendedToolName] ?? BASE_NAMES[key] ?? UNNAMED;

export function checkGaps(results: Record<string, unknown> | null | undefined): CheckGap[] {
  // Listed from what the run says it left out, not from what each check stored in its place.
  const slow = new Set(speedLimitOf(results)?.notRun);
  const out: CheckGap[] = [...slow].map((key) => ({ key: `speed.${key}`, name: checkName(key), status: "speed_limit" }));
  for (const key of leftOutOf(results)?.notRun ?? []) if (!slow.has(key)) out.push({ key: `left-out.${key}`, name: checkName(key), status: "left_out" });
  for (const [key, value] of Object.entries(results ?? {})) {
    if (key === "extended" || key === "leftOut" || slow.has(key)) continue;
    const status = statusOf(value);
    if (status === "not_configured" && OPTIONAL.has(key)) continue;
    if (status === "error" || status === "partial" || status === "not_configured") out.push({ key, name: BASE_NAMES[key] ?? UNNAMED, status });
    else if (incomplete(value)) out.push({ key, name: BASE_NAMES[key] ?? UNNAMED, status: "partial" });
  }
  const deep = results?.extended;
  for (const [key, value] of Object.entries(deep && typeof deep === "object" ? deep : {})) {
    // The signed-in crawl's own failure is one level down, and is added below.
    if (key === "authCheck" || slow.has(key)) continue;
    const status = statusOf(value);
    const gap = status === "error" || status === "partial" || status === "paused" ? status : incomplete(value) ? "partial" : null;
    if (gap) out.push({ key: `extended.${key}`, name: DEEP_NAMES[key as ExtendedToolName] ?? UNNAMED, status: gap });
  }
  const signedIn = slow.has("authCheck") ? null : signedInCrawlStatus(results);
  if (signedIn?.state === "failed") out.push({ key: "signed-in", name: "Signed-in pages", status: "error" });
  else if (signedIn?.state === "partial") out.push({ key: "signed-in", name: "Signed-in pages", status: "partial" });
  return out;
}
