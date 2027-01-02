// Scan profiles: which of the extended-tool suite's tools run for a given
// scan. Replaces the old binary ExecuteScanOptions.runExtendedTools flag
// (all-or-nothing) with a named profile plus optional per-tool overrides —
// see scanExecution.ts's runExtendedTools() for where this is consumed.
//
// Each tool's own PR adds its own key here, in whichever profile(s) it
// belongs — additive, no restructuring, same precedent compliance.ts and
// fixDifficulty.ts already set for their own tables. This list used to also
// name Kiterunner, Arjun, WPScan CLI, CMSmap, Gospider, Photon, WhatWaf and
// Dalfox; all eight now exist and are wired.

import { activeTestingEnabled } from "./activeTesting";

export type ExtendedToolName =
  | "nuclei"
  | "zap"
  | "sqlmap"
  | "commix"
  | "dalfox"
  | "nmap"
  | "subdomains"
  | "deepTls"
  | "secretScan"
  | "dependencyManifest"
  | "dockerBaseImage"
  | "trivyImage"
  | "trivyConfig"
  | "sast"
  | "workflowSecurity"
  | "scorecard"
  | "authCheck"
  | "whatwaf"
  | "wpscan"
  | "cmsmap"
  | "photon"
  | "gospider"
  | "zapAjaxSpider"
  | "metadataLeak"
  | "kiterunner"
  | "arjun"
  | "sessionCheck"
  | "jwtAnalysis"
  | "cloudPosture"
  | "m365"
  | "workspace"
  | "httpx"
  | "contentDiscovery"
  | "credentialSpray"
  | "strix"
  | "cairn"
  | "apiSpecInjection"
  | "apiSignedIn"
  | "badsecrets"
  | "katana"
  | "networkExposure"
  | "prowler";

// Single source of truth for "what are the extended tools". `full` is
// DERIVED from this list (below), not hand-typed — a hand-typed literal is
// exactly how EXTENDED_TOOL_PREFIXES (extendedToolCheckIds.ts) missed
// trivy-image/trivy-config when Trivy was added to the suite. Deriving
// makes "full enables everything" a tautology by construction rather than
// something that needs constant vigilance as tools are added.
export const EXTENDED_TOOL_NAMES: readonly ExtendedToolName[] = [
  "nuclei",
  "zap",
  "sqlmap",
  "commix",
  "dalfox",
  "nmap",
  "subdomains",
  "deepTls",
  "secretScan",
  "dependencyManifest",
  "dockerBaseImage",
  "trivyImage",
  "trivyConfig",
  "sast",
  "workflowSecurity",
  "scorecard",
  "authCheck",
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
  "jwtAnalysis",
  "cloudPosture",
  "m365",
  "workspace",
  "httpx",
  "contentDiscovery",
  "credentialSpray",
  "strix",
  "cairn",
  "apiSpecInjection",
  "apiSignedIn",
  "badsecrets",
  "katana",
  "networkExposure",
  "prowler",
];

// The opt-in offensive suite: tools that generate brute-force or real attack
// traffic. They are gated to the Tier A `offensive` profile ONLY and are
// deliberately excluded from `full` (and every other profile), so a normal
// scheduled scan never runs them. strix/cairn (autonomous exploit agents),
// contentDiscovery (directory/vhost brute-force) and credentialSpray (login
// brute-force) all belong here. See docs/USER-GUIDE §6 and planAccess.ts.
export const OFFENSIVE_ONLY_TOOLS: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>([
  "contentDiscovery",
  "credentialSpray",
  "strix",
  "cairn",
]);

// Tools that stay in the suite but are held OUT of the default `full` profile
// because they can't be verified against a hermetic local target in CI (they
// have no real-binary `*.integration.test.ts`), per CLAUDE.md rule 15: "take a
// tool out of the full profile rather than leave it unverified."
//   - wpscan / cmsmap: need a real WordPress/CMS target to exercise, which CI
//     has no hermetic fixture for; they remain in the opt-in, CMS-detection-
//     gated `cms` profile.
//   - photon: not installed anywhere. The PyPI `photon` package puts no
//     `photon` command on PATH, so photon.ts reports not_configured; it
//     remains in the opt-in `osint` profile for when a real install exists.
//   - sqlmap / commix / dalfox: owner decision 2026-10-30. They send injection
//     test payloads (SQL, OS-command and XSS probes) at the target, which is the
//     most intrusive thing the default profile did. The default profile now
//     keeps to detection and configuration checks; these remain available in
//     the opt-in `api` profile, and in offensive/ai-pentest.
// nmap, zap and arjun, which DO now have integration tests, stay in `full`.
// This only narrows `full`: a tool here is still reachable through whichever
// explicit profile lists it, and through offensive/ai-pentest (which spread
// every key). whatwaf's full-profile membership is handled separately.
export const EXCLUDED_FROM_FULL: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>([
  "wpscan",
  "cmsmap",
  "photon",
  "sqlmap",
  "commix",
  "dalfox",
]);

export type ScanProfile = "safe" | "full" | "api" | "cms" | "osint" | "exposure" | "offensive" | "ai-pentest";

// The `exposure` profile's whole tool list, and its ceiling: the managed
// exposure review (Lookout, docs/DEFENSIVE-ASSESSMENT-PLAN.md) is sold as
// "no exploitation, no test payloads", so nothing that sends one may run under
// it. That rules out the injection testers (sqlmap, commix, dalfox), ZAP's AJAX
// spider, the offensive-only suite, and proof-of-exploit re-checks (see
// isNonIntrusiveProfile). Only tools with a real-binary *.integration.test.ts
// are listed (CLAUDE.md rule 15). subdomains has none (subfinder only queries
// third-party sources, so there is no hermetic target), and the base suite
// already covers certificate-transparency subdomains. nuclei, deepTls and ZAP
// run in their non-intrusive modes here: nuclei without the payload-sending
// baseline tags (nuclei.ts), testssl.sh without its Heartbleed, CCS,
// Ticketbleed and ROBOT probes (deepTls.ts), and ZAP passive-only (zap.ts):
// spider and passive rules, never the active scanner. metadataLeak needs no
// binary; under this profile it reads only the documents the base crawl
// recorded, since gospider, photon and katana are left out: they don't honour
// robots.txt, which the Lookout copy promises.
// m365 runs no binary: it only reads the customer's Microsoft 365 settings
// through Graph with their admin's consent (scanners/m365Posture.ts), and
// unit tests over recorded Graph JSON stand in for the integration test.
export const EXPOSURE_TOOLS: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>([
  "httpx",
  "m365",
  "workspace",
  "networkExposure",
  "nmap",
  "nuclei",
  "zap",
  "deepTls",
  "metadataLeak",
]);

/**
 * The tools that may run while active testing is switched off (activeTesting.ts).
 * An allow-list, so a tool added later stays off until someone decides it only
 * reads: ordinary page requests, connection and version checks, the customer's
 * own repository, or an account they connected. nuclei, zap and deepTls are here
 * because isNonIntrusiveProfile() puts them in their passive modes.
 */
export const PASSIVE_TOOLS: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>([
  ...EXPOSURE_TOOLS,
  "subdomains",
  "secretScan",
  "dependencyManifest",
  "dockerBaseImage",
  "trivyImage",
  "trivyConfig",
  "sast",
  "workflowSecurity",
  "scorecard",
  "authCheck",
  "apiSignedIn",
  "photon",
  "gospider",
  "katana",
  "jwtAnalysis",
  "badsecrets",
  "cloudPosture",
  "prowler",
]);

/**
 * The tools that may run on a site with a list of pages never to visit
 * (leftOut.ts): they ask only for the site's first page, send through our own
 * fetch, take the list themselves (zap, katana), or don't contact the site. An
 * allow-list, so a tool added later stays off such a site until someone checks it.
 * nuclei has no option for it; gospider and photon do katana's job and haven't been checked.
 */
export const KEEPS_TO_LEFT_OUT: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>([
  "httpx", "m365", "workspace", "networkExposure", "nmap", "zap", "deepTls", "metadataLeak", "subdomains",
  "secretScan", "dependencyManifest", "dockerBaseImage", "trivyImage", "trivyConfig", "sast", "workflowSecurity", "scorecard",
  "authCheck", "apiSignedIn", "katana", "jwtAnalysis", "badsecrets", "cloudPosture", "prowler",
]);

/** The tools in `config` that would have run, but can't be held to the site's list. */
export function notRunForLeftOut(config: Record<ExtendedToolName, boolean>): ExtendedToolName[] {
  const wanted = applyActiveTestingSwitch(config);
  return EXTENDED_TOOL_NAMES.filter((n) => wanted[n] && !KEEPS_TO_LEFT_OUT.has(n));
}

/** Passive only in the modes isNonIntrusiveProfile() puts them in; under any other profile they send test input. */
const ACTIVE_MODE_TOOLS: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>(["nuclei", "zap", "deepTls"]);

/** The tool map with everything that isn't passive forced off, while active testing is switched off. */
export function applyActiveTestingSwitch(config: Record<ExtendedToolName, boolean>): Record<ExtendedToolName, boolean> {
  if (activeTestingEnabled()) return config;
  return Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, config[n] && PASSIVE_TOOLS.has(n)])) as Record<ExtendedToolName, boolean>;
}

/**
 * Profiles that must never send a test payload: no injection testers, no
 * active scan, no proof-of-exploit re-check. `safe` runs no extended tools at
 * all; `exposure` runs only EXPOSURE_TOOLS, with nuclei and deepTls restricted
 * and ZAP passive-only. Every profile is one while active testing is off.
 */
export function isNonIntrusiveProfile(profile: ScanProfile): boolean {
  return !activeTestingEnabled() || isPassiveByDesign(profile);
}

/** Passive whatever the switch says. */
function isPassiveByDesign(profile: ScanProfile): boolean {
  return profile === "safe" || profile === "exposure";
}

// A reasonable starting proposal for the api/cms/osint subsets, not a
// locked product decision — easy to adjust later since it's one config
// table with no other code depending on the exact membership.
const SCAN_PROFILES: Record<ScanProfile, Partial<Record<ExtendedToolName, boolean>>> = {
  safe: {},
  full: Object.fromEntries(EXTENDED_TOOL_NAMES.filter((n) => !OFFENSIVE_ONLY_TOOLS.has(n) && !EXCLUDED_FROM_FULL.has(n)).map((n) => [n, true])) as Record<ExtendedToolName, boolean>,
  // Request/response attack surface: injection + active scanning + authenticated headers.
  api: { nuclei: true, zap: true, sqlmap: true, commix: true, dalfox: true, authCheck: true, whatwaf: true, zapAjaxSpider: true, kiterunner: true, arjun: true, sessionCheck: true, jwtAnalysis: true, apiSpecInjection: true, apiSignedIn: true, badsecrets: true, katana: true },
  // CMS-specific attack surface: nuclei's tech-scoped tags cover WP/Drupal/Joomla;
  // active scan + XSS are the classic CMS admin/comment-form vectors.
  cms: { nuclei: true, zap: true, authCheck: true, whatwaf: true, wpscan: true, cmsmap: true, zapAjaxSpider: true, badsecrets: true },
  // Passive reconnaissance / supply-chain inventory — no active exploitation.
  osint: {
    subdomains: true,
    deepTls: true,
    nmap: true,
    networkExposure: true,
    secretScan: true,
    dependencyManifest: true,
    dockerBaseImage: true,
    trivyImage: true,
    trivyConfig: true,
    sast: true,
    workflowSecurity: true,
    scorecard: true,
    photon: true,
    gospider: true,
    metadataLeak: true,
    cloudPosture: true,
    prowler: true,
    m365: true,
    workspace: true,
    httpx: true,
    katana: true,
  },
  // Managed exposure review: open ports, services and known misconfigurations,
  // with no payloads. See EXPOSURE_TOOLS for why each tool is in or out.
  exposure: Object.fromEntries([...EXPOSURE_TOOLS].map((n) => [n, true])) as Record<ExtendedToolName, boolean>,
  // Tier A opt-in offensive mode: the full active suite PLUS the offensive-only
  // tools (directory/vhost brute-force, login credential spraying, and the
  // autonomous exploit agents). Reachable ONLY by a Tier A account that has
  // recorded a per-scan authorization for the target (offensive_scan_authorizations)
  // against an ownership-verified domain — enforced in run-queued-scan-jobs.ts,
  // not here. credentialSpray/strix/cairn stay not_configured until the owner
  // supplies their inputs (a sacrificial test account / an LLM key), so enabling
  // the profile does not by itself fire a real attack.
  offensive: Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, true])) as Record<ExtendedToolName, boolean>,
  // AI-powered pentest: runs Strix alongside the full active-scan suite.
  // Strix uses LLM inference ($2-5/scan), so this profile is gated to
  // Agency tier or higher — see docs/SPRINT-PLAN.md Sprint 18.
  "ai-pentest": {
    ...Object.fromEntries(EXTENDED_TOOL_NAMES.map((n) => [n, true])),
    strix: true,
  } as Record<ExtendedToolName, boolean>,
};

/**
 * Resolves a profile (plus optional bundle overrides) into a tool-enable map
 * carrying every ExtendedToolName, present whether enabled or not.
 * bundleOverrides, when given, win over the base profile's own tool list —
 * see scan_bundles (Item 3). Deliberately names no count: the previous
 * "all-14-keys-present" wording went stale as tools were added.
 */
/** True for a stored value that names a real profile. */
export function isScanProfile(value: unknown): value is ScanProfile {
  return typeof value === "string" && Object.prototype.hasOwnProperty.call(SCAN_PROFILES, value);
}

export function resolveToolConfig(
  profile: ScanProfile,
  bundleOverrides?: Partial<Record<ExtendedToolName, boolean>>
): Record<ExtendedToolName, boolean> {
  return applyActiveTestingSwitch(chosenTools(profile, bundleOverrides));
}

/** Would this site's scans look for it if active testing were on? `tool` null: the customer's own nuclei checks. */
export function needsActiveTesting(tool: ExtendedToolName | null, profile: ScanProfile, bundleOverrides?: Partial<Record<ExtendedToolName, boolean>>): boolean {
  if (activeTestingEnabled() || isPassiveByDesign(profile)) return false;
  return chosenTools(profile, bundleOverrides)[tool ?? "nuclei"] && (tool === null || !PASSIVE_TOOLS.has(tool));
}

/** Would any of these tools, run under this profile, send test input? Never while active testing is off. */
export function toolsSendTestInput(tools: readonly ExtendedToolName[], profile: ScanProfile): boolean {
  if (!activeTestingEnabled()) return false;
  return tools.some((t) => !PASSIVE_TOOLS.has(t) || (ACTIVE_MODE_TOOLS.has(t) && !isPassiveByDesign(profile)));
}

/**
 * Would a scan with this configuration send test input? The worker holds one
 * that would to the customer's engagements (engagementHold.ts). Any profile that
 * isn't passive counts, since it re-proves findings whichever tools run; so does
 * a passive one whose bundle adds an active tool.
 */
export function usesActiveTools(profile: ScanProfile, bundleOverrides?: Partial<Record<ExtendedToolName, boolean>>): boolean {
  if (!isNonIntrusiveProfile(profile)) return true;
  const chosen = chosenTools(profile, bundleOverrides);
  return toolsSendTestInput(EXTENDED_TOOL_NAMES.filter((t) => chosen[t]), profile);
}

/** What the profile and bundle ask for, before the active-testing switch. */
function chosenTools(profile: ScanProfile, bundleOverrides?: Partial<Record<ExtendedToolName, boolean>>): Record<ExtendedToolName, boolean> {
  const merged = { ...SCAN_PROFILES[profile], ...bundleOverrides };
  const result = {} as Record<ExtendedToolName, boolean>;
  for (const name of EXTENDED_TOOL_NAMES) {
    // A bundle over `exposure` may switch its tools off but never add one:
    // the profile's promise of no payloads has to survive a tool_overrides row.
    result[name] = (merged[name] ?? false) && (profile !== "exposure" || EXPOSURE_TOOLS.has(name));
  }
  return result;
}

/**
 * True when a resolved scan configuration would run any OFFENSIVE_ONLY_TOOLS,
 * and must therefore pass run-queued-scan-jobs.ts's Tier A + per-target
 * authorization gate before it runs.
 *
 * Derived from the resolved tool map, never from a list of profile names.
 * A `profile === "offensive"` check used to be the gate's condition, and it
 * missed `ai-pentest`, which spreads every tool key and so enables the same
 * four offensive-only tools; migration 051 made that value storable, and
 * MonitoredTargets.tsx writes scan_profile straight from the browser under
 * RLS with no server-side validation, so any owner could reach it. Deriving
 * the answer here means a new profile — or a scan bundle's tool_overrides —
 * that enables an offensive tool is gated automatically rather than silently
 * bypassing it.
 */
export function enablesOffensiveTools(
  profile: ScanProfile,
  bundleOverrides?: Partial<Record<ExtendedToolName, boolean>>
): boolean {
  // What was asked for, not what the switch lets through: the authorisation
  // gate has to hold on its own.
  const config = chosenTools(profile, bundleOverrides);
  for (const tool of OFFENSIVE_ONLY_TOOLS) {
    if (config[tool]) return true;
  }
  return false;
}
