// Which checks in a stored scan didn't finish, in plain words. Finding nothing
// in a check that failed isn't a clean result, so the scan page, the executive
// PDF and the Lookout report all say so from here. Pure, client-safe.
//
// A deep check that is only "not_configured" isn't listed: a scan profile that
// leaves it out stores the same thing (runExtendedTools), and every scan would
// then list a page of checks nobody asked for.
import { signedInCrawlStatus } from "./signedInCrawlStatus";
import type { ExtendedToolName } from "./scanProfiles";
import { NEVER_HELD, PROGRAMS, keepsTo, type Program } from "./toolSpeed";

export type CheckGapStatus = "error" | "partial" | "not_configured" | "paused" | "speed_limit";
export type CheckGap = { key: string; name: string; status: CheckGapStatus };

export const GAP_WORDS: Record<CheckGapStatus, string> = { error: "could not complete", partial: "completed only in part", not_configured: "was not available", paused: "paused while active testing is switched off", speed_limit: "was not run, to keep to the agreed speed limit" };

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
export type SpeedLimitResult = { perSecond: number; engagementId: string; notRun: string[]; /** Started, and stopped because the limit made them take too long. */ unfinished?: string[]; ran?: string[] };

/** What a run that has ended stores. A check that failed is not said to have run. */
export function speedLimitResult(pace: { perSecond: number; engagementId: string; notRun: Set<string>; ran: Set<string>; unfinished: Set<string> }, extended: Record<string, unknown> | null | undefined): SpeedLimitResult {
  const ran = [...pace.ran].filter((c) => !pace.unfinished.has(c) && statusOf(extended?.[c]) !== "error");
  return { perSecond: pace.perSecond, engagementId: pace.engagementId, notRun: [...pace.notRun].sort(), unfinished: [...pace.unfinished].sort(), ran: ran.sort() };
}

/** An engagement keeps one list for all its runs (speed_checks_not_run), so a check that ran or was cut short says so in front of its name. */
export const speedRecord = (r: SpeedLimitResult): string[] => [...r.notRun, ...(r.ran ?? []).map((c) => `ran:${c}`), ...(r.unfinished ?? []).map((c) => `unfinished:${c}`)];

/** That list read back, by name. One that finished on one system and not on another is unfinished. */
export function speedRecordNames(list: readonly string[] | null | undefined): { notRun: string[]; unfinished: string[]; ran: string[] } {
  const all = list ?? [];
  const names = (keys: readonly string[]) => [...new Set(keys.map(checkName))].sort();
  const starting = (word: string) => all.filter((c) => c.startsWith(word)).map((c) => c.slice(word.length));
  const notRun = names(all.filter((c) => !c.includes(":")));
  const unfinished = names(starting("unfinished:"));
  return { notRun, unfinished, ran: names(starting("ran:")).filter((n) => !notRun.includes(n) && !unfinished.includes(n)) };
}

export function speedLimitOf(results: Record<string, unknown> | null | undefined): SpeedLimitResult | null {
  const v = (results?.extended as { speedLimit?: SpeedLimitResult } | null | undefined)?.speedLimit;
  return v && Array.isArray(v.notRun) ? v : null;
}

/** A check's name in plain words, from its key in the results. */
export const checkName = (key: string): string => DEEP_NAMES[key as ExtendedToolName] ?? BASE_NAMES[key] ?? UNNAMED;

/** The attack tools that run with this speed limit and those that don't, by name. With no limit chosen yet, what runs at the highest. */
export function toolsUnderALimit(perSecond: number | null, programs: Readonly<Record<string, Program>> = PROGRAMS): { run: string[]; not: string[] } {
  const all = Object.values(programs);
  const names = (checks: readonly string[]) => [...new Set(checks.map(checkName))].sort();
  const run = names(all.filter((p) => keepsTo(p, perSecond ?? 50)).flatMap((p) => p.checks));
  return { run, not: names([...all.flatMap((p) => p.checks), ...NEVER_HELD]).filter((n) => !run.includes(n)) };
}

export function checkGaps(results: Record<string, unknown> | null | undefined): CheckGap[] {
  // Listed from what the run says it left out, not from what each check stored in its place.
  const slow = new Set(speedLimitOf(results)?.notRun);
  const out: CheckGap[] = [...slow].map((key) => ({ key: `speed.${key}`, name: checkName(key), status: "speed_limit" }));
  // Cut short, whatever it stored for itself.
  for (const key of speedLimitOf(results)?.unfinished ?? []) {
    slow.add(key);
    out.push({ key: `speed.${key}`, name: checkName(key), status: "partial" });
  }
  for (const [key, value] of Object.entries(results ?? {})) {
    if (key === "extended" || slow.has(key)) continue;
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
