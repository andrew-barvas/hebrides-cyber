// CVE enrichment for the three fingerprint.ts riskySoftware entries osv.ts's
// own header comment explicitly excludes: WordPress core, PHP, and Apache.
// None of them are npm packages, so OSV.dev has no reliable single ecosystem
// to query for them (see ./osv.ts's header). This module closes that gap
// with two real data sources instead of one generalised OSV call:
//
// - WordPress core: WPScan's `/wordpresses/{version}` endpoint — the same
//   API wpvdb.ts already uses for WordPress *plugin* vulnerabilities, keyed
//   by version instead of slug. Same WPSCAN_API_TOKEN, same auth header,
//   same response shape (`{ "<version>": { vulnerabilities: [...] } }`).
// - PHP / Apache: NIST's NVD CVE API 2.0, queried by CPE name
//   (`cpeName=cpe:2.3:a:<vendor>:<product>:<version>:...`) rather than the
//   date-range query src/lib/newsletter.ts's fetchRecentHighSeverityCves
//   uses — same endpoint, same User-Agent/timeout discipline, different
//   query shape.
//
// Enrichment only, exactly like wpvdb.ts: this module does no detection of
// its own. It's called from src/lib/scanners/index.ts after fingerprint.ts
// resolves, keyed off its riskySoftware array. Never throws (see
// docs/SCANNER-CONVENTIONS.md rule 4 and this codebase's universal
// never-throw contract for scanner modules), but a lookup that failed is
// never reported as a clean "checked": findingLifecycle.ts would otherwise
// mark last scan's CVE findings fixed whenever NVD rate-limited us
// (CLAUDE.md rule 7). The per-item functions return null for "couldn't
// look", distinct from [] for "looked, nothing applies".
import type { Finding } from "./index";
import type { RiskyTech } from "./fingerprint";
import type { EndOfLifeResult } from "./endOfLife";
import { vulnerabilityAppliesToVersion, wpVulnSeverity } from "./wpvdb";
import { bestNvdCvss, type NvdCvssMetrics } from "../cvss";

const WPSCAN_API_BASE = "https://wpscan.com/api/v3";
const NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
// Every outbound request in this codebase carries AbortSignal.timeout() so a
// hung third party can't hang a scan (docs/SCANNER-CONVENTIONS.md).
const REQUEST_TIMEOUT_MS = 8_000;
const NVD_TIMEOUT_MS = 15_000;
const NVD_USER_AGENT = "HebridesCyberBot/1.0 (+https://hebridescyber.co.uk)";

// NVD's public unauthenticated rate limit is 5 requests/30s (same limit
// src/lib/newsletter.ts's fetchRecentHighSeverityCves documents). This
// module calls NVD at most twice per scan (PHP once, Apache once, only when
// fingerprint.ts actually detected a risky version of each), but a worker
// batch runs many scans back to back, so NVD_API_KEY (50 requests/30s) is
// sent when set. A rate-limited lookup reports the check as not run.
function nvdHeaders(): Record<string, string> {
  const key = process.env.NVD_API_KEY;
  return { "User-Agent": NVD_USER_AGENT, ...(key ? { apiKey: key } : {}) };
}

// ---- WordPress core (WPScan) -----------------------------------------------

// Same raw shape wpvdb.ts's fetchPluginVulnerabilities parses, just keyed by
// version instead of plugin slug.
type WpScanVulnerability = {
  id?: number;
  title?: string;
  fixed_in?: string | null;
  vuln_type?: string;
  references?: { url?: string[]; cve?: string[] };
};
type WpScanCoreResponse = Record<string, { vulnerabilities?: WpScanVulnerability[] } | undefined>;

async function fetchWordPressCoreVulnerabilities(version: string, token: string): Promise<WpScanVulnerability[] | null> {
  try {
    const res = await fetch(`${WPSCAN_API_BASE}/wordpresses/${encodeURIComponent(version)}`, {
      headers: { Authorization: `Token token=${token}` },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    });
    // WPScan doesn't track this exact version string — not an error, just
    // nothing to report.
    if (res.status === 404) return [];
    if (!res.ok) return null;
    const body = (await res.json()) as WpScanCoreResponse;
    return body[version]?.vulnerabilities ?? [];
  } catch {
    return null;
  }
}

/**
 * Looks up real CVE-backed vulnerabilities for a detected WordPress core
 * version via WPScan's Vulnerability Database. Gated on WPSCAN_API_TOKEN.
 * Returns null when it couldn't look (token unset, or WPScan failed), which
 * checkSoftwareCveDb() turns into a not-run status rather than "clean".
 *
 * Same "skip rather than guess" version-matching discipline as wpvdb.ts:
 * a vulnerability only applies when its fixed_in is null (still unpatched
 * upstream) or the detected version numerically precedes it.
 */
export async function checkWordPressCoreCves(version: string): Promise<Finding[] | null> {
  const token = process.env.WPSCAN_API_TOKEN;
  if (!token) return null;

  const raw = await fetchWordPressCoreVulnerabilities(version, token);
  if (!raw) return null;
  if (raw.length === 0) return [];

  const applicable = raw.filter((v) => vulnerabilityAppliesToVersion(v, version));
  if (applicable.length === 0) return [];

  return applicable.map((v) => {
    const id = v.id !== undefined ? String(v.id) : "unknown";
    const cveIds = (v.references?.cve ?? []).map((c) => (c.toUpperCase().startsWith("CVE-") ? c.toUpperCase() : `CVE-${c}`));
    const fixedIn = v.fixed_in ?? null;
    const title = v.title ?? `Vulnerability in WordPress core`;
    return {
      checkId: `softwareCveDb.wordpressCore:${id}`,
      severity: wpVulnSeverity(v.vuln_type ?? null),
      title: `WordPress core ${version} — ${title}`,
      detail: fixedIn
        ? `WPScan's vulnerability database lists this as fixed in version ${fixedIn} — the detected version ${version} predates that fix.${v.vuln_type ? ` Vulnerability type: ${v.vuln_type}.` : ""}`
        : `WPScan's vulnerability database lists this as still unpatched upstream as of its last update — no fixed version exists yet.${v.vuln_type ? ` Vulnerability type: ${v.vuln_type}.` : ""}`,
      cveIds,
    } satisfies Finding;
  });
}

// ---- Generic NVD CPE lookup (PHP / Apache) ---------------------------------

type NvdCveEntry = {
  id?: string;
  descriptions?: Array<{ lang?: string; value?: string }>;
  metrics?: NvdCvssMetrics;
  /** The date CISA listed it as exploited; absent when it isn't listed. */
  cisaExploitAdd?: string;
};

type NvdParsedCve = { cveId: string; description: string; cvssScore: number | null; knownExploited: boolean };

const NVD_BUNDLE_CAP = 30;
/** NVD's own maximum, so one request reads every CVE for a version. */
const NVD_PAGE_SIZE = 2000;

function severityFromCvss(maxScore: number | null): Finding["severity"] {
  if (maxScore === null) return "medium";
  if (maxScore >= 9) return "critical";
  if (maxScore >= 7) return "high";
  return "medium";
}

async function fetchNvdCvesForCpe(cpeName: string): Promise<NvdParsedCve[] | null> {
  try {
    // isVulnerable: without it NVD also returns flaws in other products that
    // only list this one as what they run on (a mod_perl bug "with Apache").
    const url = `${NVD_API_BASE}?cpeName=${encodeURIComponent(cpeName)}&isVulnerable&resultsPerPage=${NVD_PAGE_SIZE}`;
    const res = await fetch(url, {
      signal: AbortSignal.timeout(NVD_TIMEOUT_MS),
      headers: nvdHeaders(),
    });
    if (!res.ok) return null;

    const json = (await res.json()) as { vulnerabilities?: Array<{ cve?: NvdCveEntry }> };
    return (json.vulnerabilities ?? []).map((v) => {
      const cve = v.cve;
      return {
        cveId: cve?.id ?? "",
        description: (cve?.descriptions ?? []).find((d) => d.lang === "en")?.value ?? "",
        cvssScore: bestNvdCvss(cve?.metrics)?.score ?? null,
        knownExploited: Boolean(cve?.cisaExploitAdd),
      };
    }).filter((c) => c.cveId);
  } catch {
    return null;
  }
}

/**
 * Generic NVD CPE-based CVE lookup, used for both PHP and Apache with
 * different vendor/product CPE strings. Bundles every matched CVE into a
 * single Finding rather than one Finding per CVE — an old PHP/Apache
 * install can easily have dozens of matches, and one Finding per CVE would
 * flood a scan report. Severity is derived from the highest CVSS score
 * across all matched CVEs (>= 9 critical, >= 7 high, else medium), and
 * cveIds is capped at NVD_BUNDLE_CAP so the finding stays a reasonable size
 * even when NVD returns far more; known-exploited CVEs come first, so the
 * cap never drops one for a merely higher-scored CVE. Returns null when the
 * NVD request failed.
 *
 * `packagedBy` names the Linux distribution in the version banner. It fixes
 * flaws without changing the version number, so the match is then only
 * something to confirm ("low", as endOfLife.ts treats the same banner).
 */
export async function checkNvdCpeVulnerabilities(
  vendor: string,
  product: string,
  version: string,
  displayName: string,
  packagedBy?: string
): Promise<Finding[] | null> {
  const cpeName = `cpe:2.3:a:${vendor}:${product}:${version}:*:*:*:*:*:*:*`;
  const cves = await fetchNvdCvesForCpe(cpeName);
  if (!cves) return null;
  if (cves.length === 0) return [];

  const sorted = [...cves].sort((a, b) => Number(b.knownExploited) - Number(a.knownExploited) || (b.cvssScore ?? 0) - (a.cvssScore ?? 0));
  const maxScore = cves.reduce<number | null>((max, c) => (c.cvssScore === null ? max : Math.max(max ?? 0, c.cvssScore)), null);
  const cveIds = sorted.map((c) => c.cveId).slice(0, NVD_BUNDLE_CAP);
  const totalCount = sorted.length;

  return [
    {
      checkId: `softwareCveDb.nvdCpe:${vendor}-${product}:${version}`,
      severity: packagedBy ? "low" : severityFromCvss(maxScore),
      title: `${totalCount} known CVE(s) for ${displayName} ${version}`,
      detail:
        `NVD lists ${totalCount} CVE(s) matching ${displayName} ${version}` +
        (totalCount > cveIds.length ? ` (the ${cveIds.length} most serious shown)` : "") +
        (maxScore !== null ? `. Highest CVSS score: ${maxScore}.` : ".") +
        (packagedBy
          ? ` The server names ${packagedBy}, which fixes flaws without changing the version number, so some or all of these may already be fixed: check ${packagedBy}'s security notices for the installed package.`
          : "") +
        (sorted[0]?.description ? ` Example: ${sorted[0].description}` : ""),
      cveIds,
      ...(packagedBy ? { metadata: { packagedBy } } : {}),
    } satisfies Finding,
  ];
}

// ---- Orchestration ----------------------------------------------------------

// "partial": some lookups answered and their findings are kept, but at least
// one couldn't look, so findingLifecycle.ts must not resolve anything from
// this check this scan (it treats partial/error/not_configured as not run).
export type SoftwareCveDbResult =
  | { status: "checked"; findings: Finding[]; incompleteChecks?: string[] }
  | { status: "partial"; findings: Finding[]; note: string }
  | { status: "not_applicable"; note: string }
  | { status: "not_configured"; note: string }
  | { status: "error"; note: string };

/**
 * fingerprint.ts / webapp.ts technology name → its NVD CPE vendor:product.
 * Used here for PHP and Apache, and by src/lib/emergingThreats.ts to read
 * which of our detected technologies a newly exploited CVE's NVD
 * configurations cover.
 *
 * Every entry was checked against a real NVD CVE record's configurations
 * (services.nvd.nist.gov/rest/json/cves/2.0?cveId=…) before being added — the
 * CVE named beside each one. Products are written exactly as they appear in
 * the CPE string, CPE escaping included (Joomla's is "joomla\!"). A wrong
 * entry would silently match nothing, so don't add one from memory.
 */
export const NVD_CPE_BY_NAME: Record<string, { vendor: string; product: string }> = {
  PHP: { vendor: "php", product: "php" }, // CVE-2024-4577
  // "http_server" is Apache httpd's real NIST CPE dictionary product name —
  // not "apache" or "httpd".
  Apache: { vendor: "apache", product: "http_server" }, // CVE-2021-41773, CVE-2021-42013
  // NVD moved nginx to F5's vendor name; even CVE-2013-2028 now reads f5:nginx.
  Nginx: { vendor: "f5", product: "nginx" }, // CVE-2021-23017, CVE-2022-41741
  IIS: { vendor: "microsoft", product: "internet_information_services" }, // CVE-2017-7269
  WordPress: { vendor: "wordpress", product: "wordpress" }, // CVE-2022-21661
  Drupal: { vendor: "drupal", product: "drupal" }, // CVE-2018-7600
  Joomla: { vendor: "joomla", product: "joomla\\!" }, // CVE-2023-23752
  // Checked against NVD's CVE API (virtualMatchString, 2026-10-19): TYPO3 473
  // CVEs, Moodle 641, Umbraco 57 (4 under "umbraco:umbraco"), Craft 97,
  // PrestaShop 95, OpenCart 39.
  TYPO3: { vendor: "typo3", product: "typo3" },
  Moodle: { vendor: "moodle", product: "moodle" },
  Umbraco: { vendor: "umbraco", product: "umbraco_cms" },
  "Craft CMS": { vendor: "craftcms", product: "craft_cms" },
  PrestaShop: { vendor: "prestashop", product: "prestashop" },
  OpenCart: { vendor: "opencart", product: "opencart" },
  jQuery: { vendor: "jquery", product: "jquery" }, // CVE-2020-11023
  Bootstrap: { vendor: "getbootstrap", product: "bootstrap" }, // CVE-2019-8331
  // AngularJS (1.x) is "angularjs:angularjs", not "angular.js".
  AngularJS: { vendor: "angularjs", product: "angularjs" }, // CVE-2022-25844
  Angular: { vendor: "angular", product: "angular" }, // CVE-2021-4231
  Lodash: { vendor: "lodash", product: "lodash" }, // CVE-2021-23337
  "Moment.js": { vendor: "momentjs", product: "moment" }, // CVE-2022-24785
  "Underscore.js": { vendor: "underscorejs", product: "underscore" }, // CVE-2021-23358
};

/** The families checkSoftwareCveDb can look up. */
const LOOKUP_FAMILIES = new Set(["WordPress", "PHP", "Apache"]);

/**
 * What to look up: fingerprint.ts's hand-set riskySoftware, plus any
 * WordPress/PHP/Apache version endoflife.date says is past its end of life
 * (audit 2026-11 M4). The hand-set table works by major version only, so
 * PHP 8.0 and 8.1 or Apache 2.2 (all end-of-life) never reached NVD from it.
 * A failed or missing end-of-life check adds nothing, never removes a
 * hand-set entry.
 */
export function softwareCveCandidates(riskySoftware: RiskyTech[], endOfLife: EndOfLifeResult | null): RiskyTech[] {
  const out = [...riskySoftware];
  if (endOfLife?.status !== "checked") return out;
  for (const item of endOfLife.items) {
    if (item.state !== "unsupported" || !LOOKUP_FAMILIES.has(item.tech)) continue;
    if (out.some((r) => r.name === item.tech)) continue;
    const when = item.eolDate ? ` on ${item.eolDate}` : "";
    out.push({ name: item.tech, version: item.version, reason: `${item.label} ${item.cycle} reached its end of life${when} and no longer gets security fixes.`, ...(item.packagedBy ? { packagedBy: item.packagedBy } : {}) });
  }
  return out;
}

/**
 * Enriches fingerprint.ts's riskySoftware entries with real CVE data for
 * the three software families OSV.dev doesn't cover: WordPress core, PHP,
 * and Apache. Returns not_applicable when none of those three appear in
 * riskySoftware — this module has nothing to say about jQuery, Bootstrap,
 * Angular, etc. from KNOWN_RISKY, which are out of scope here.
 *
 * Runs each applicable lookup independently via Promise.allSettled so one
 * failing lookup (WPScan down, NVD rate-limited) never suppresses findings
 * from the others, then reports the check as partial (some looked), error
 * (none looked) or not_configured (only the missing WPScan token stopped
 * it). Never throws — same contract as every scanner module.
 */
export async function checkSoftwareCveDb(riskySoftware: RiskyTech[]): Promise<SoftwareCveDbResult> {
  try {
    const wordpress = riskySoftware.find((r) => r.name === "WordPress");
    const php = riskySoftware.find((r) => r.name === "PHP");
    const apache = riskySoftware.find((r) => r.name === "Apache");

    if (!wordpress && !php && !apache) {
      return { status: "not_applicable", note: "No WordPress core, PHP, or Apache version was flagged as risky by fingerprint.ts." };
    }

    const tasks: { label: string; run: Promise<Finding[] | null> }[] = [];
    if (wordpress?.version) tasks.push({ label: `WordPress ${wordpress.version}`, run: checkWordPressCoreCves(wordpress.version) });
    if (php?.version) {
      const cpe = NVD_CPE_BY_NAME.PHP;
      tasks.push({ label: `PHP ${php.version}`, run: checkNvdCpeVulnerabilities(cpe.vendor, cpe.product, php.version, "PHP", php.packagedBy) });
    }
    if (apache?.version) {
      const cpe = NVD_CPE_BY_NAME.Apache;
      tasks.push({ label: `Apache ${apache.version}`, run: checkNvdCpeVulnerabilities(cpe.vendor, cpe.product, apache.version, "Apache", apache.packagedBy) });
    }

    if (tasks.length === 0) {
      return { status: "not_applicable", note: "WordPress, PHP, or Apache were flagged as risky, but none had a detected version to look up." };
    }

    const settled = await Promise.allSettled(tasks.map((t) => t.run));
    const findings: Finding[] = [];
    const failed: string[] = [];
    settled.forEach((result, i) => {
      if (result.status === "fulfilled" && result.value) findings.push(...result.value);
      else failed.push(tasks[i].label);
    });

    if (failed.length === 0) return { status: "checked", findings };
    const tokenOnly = failed.length === 1 && failed[0].startsWith("WordPress") && !process.env.WPSCAN_API_TOKEN;
    if (failed.length === tasks.length) {
      return tokenOnly
        ? { status: "not_configured", note: "WPSCAN_API_TOKEN is not set — skipping the WordPress core CVE lookup. See .env.example." }
        : { status: "error", note: `Software CVE lookup failed for: ${failed.join(", ")}` };
    }
    return { status: "partial", findings, note: `Software CVE lookup could not check: ${failed.join(", ")}` };
  } catch (err) {
    return { status: "error", note: `Software CVE lookup failed: ${(err as Error).message}` };
  }
}
