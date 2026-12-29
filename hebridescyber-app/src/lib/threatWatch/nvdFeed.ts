// Threat Watch early intake from NVD: the pure half (docs/THREAT-WATCH.md §20.11).
//
// Most makers' own sites forbid automated reading or commercial reuse of their
// advisories. NVD publishes the same facts, sent by the makers themselves, for
// services like ours to read. So the makers below are read there, one request
// each, and never from their own sites. NVD asks for the notice in nvdNotice.ts.
//
// Everything read is untrusted data. Only checked values leave this file: CVE
// ids, numbers, dates, product names and versions as plain text, CWE ids, CVSS
// vectors, and a link accepted only on the maker's own host. Descriptions are
// never kept. Nothing here fetches, writes or evaluates anything.
import { NO_FACTS, isRemoteUnauthenticated, type AdvisoryFix, type AdvisorySignal } from "./advisoryFacts";
import { ADVISORY_WINDOW_DAYS, CRITICAL_SCORE, CWE_RE, MAX_AFFECTED, MAX_FIXES, asArray, cleanVector, day, isObject, names, onVendorHost, parseFeedDate, plainText, severityFor, windowStart, type AdvisoryCandidate } from "./advisoryFeeds";
import { CVE_ID_RE } from "./catalogue";
import { PLUGIN_VENDOR } from "./nvdNotice";

const NVD_API = "https://services.nvd.nist.gov/rest/json";
export const NVD_SOURCES_URL = `${NVD_API}/source/2.0`;
export const nvdCveUrl = (cveId: string) => `https://nvd.nist.gov/vuln/detail/${cveId}`;

/** An old flaw whose record was only edited isn't news. The public list goes back as far. */
export const NVD_PUBLISHED_WITHIN_DAYS = 60;

export type NvdVendor = {
  /** As CISA's list spells it, so the maker filter on /threats has one entry for both. */
  name: string;
  /** How NVD names whoever writes the maker's records. */
  source: string;
  /** What to call it in a title, when `name` is too long for one. */
  short?: string;
  /**
   * Hosts a link may be on to be shown as the maker's advisory. Empty when the
   * maker only ever links one page for all of them: advisories that share a page
   * share a draft, so every flaw after the first would go undrafted.
   */
  hosts: string[];
  /** Reports flaws in other people's WordPress plugins, not in its own products. */
  plugins?: true;
};
export const NVD_VENDORS: readonly NvdVendor[] = [
  { name: "Cisco", source: "psirt@cisco.com", hosts: ["sec.cloudapps.cisco.com"] },
  { name: "Fortinet", source: "psirt@fortinet.com", hosts: ["fortiguard.fortinet.com"] },
  { name: "Palo Alto Networks", source: "psirt@paloaltonetworks.com", hosts: ["security.paloaltonetworks.com"] },
  { name: "Citrix", source: "secure@citrix.com", hosts: ["support.citrix.com"] },
  { name: "Ivanti", source: "3c1d8aa1-5a33-4ea4-8992-aadd6440af75", hosts: ["forums.ivanti.com", "hub.ivanti.com", "www.ivanti.com"] },
  { name: "VMware", source: "security@vmware.com", hosts: ["support.broadcom.com"] },
  { name: "SonicWall", source: "PSIRT@sonicwall.com", hosts: ["psirt.global.sonicwall.com"] },
  { name: "Zyxel", source: "security@zyxel.com.tw", hosts: ["www.zyxel.com"] },
  { name: "F5", source: "f5sirt@f5.com", hosts: ["my.f5.com"] },
  { name: "Juniper", source: "sirt@juniper.net", hosts: ["supportportal.juniper.net"] },
  { name: "Check Point", source: "cve@checkpoint.com", hosts: ["support.checkpoint.com"] },
  { name: "WatchGuard", source: "5d1c2695-1a31-4499-88ae-e847036fd7e3", hosts: ["www.watchguard.com"] },
  { name: "Sophos", source: "security-alert@sophos.com", hosts: ["www.sophos.com"] },
  { name: "Apple", source: "product-security@apple.com", hosts: ["support.apple.com"] },
  { name: "Google", source: "chrome-cve-admin@google.com", hosts: ["chromereleases.googleblog.com"] },
  { name: "Mozilla", source: "security@mozilla.org", hosts: ["www.mozilla.org"] },
  { name: "Adobe", source: "psirt@adobe.com", hosts: ["helpx.adobe.com"] },
  { name: "Atlassian", source: "security@atlassian.com", hosts: ["confluence.atlassian.com", "jira.atlassian.com"] },
  { name: "SolarWinds", source: "psirt@solarwinds.com", hosts: ["www.solarwinds.com"] },
  { name: "Progress", source: "security@progress.com", hosts: ["community.progress.com"] },
  { name: "IBM", source: "psirt@us.ibm.com", hosts: ["www.ibm.com"] },
  { name: "Hewlett Packard Enterprise (HPE)", short: "HPE", source: "security-alert@hpe.com", hosts: ["support.hpe.com", "csaf.arubanetworking.hpe.com"] },
  { name: "Dell", source: "secure@dell.com", hosts: ["www.dell.com"] },
  { name: "SAP", source: "cna@sap.com", hosts: ["me.sap.com"] },
  { name: "ServiceNow", source: "psirt@servicenow.com", hosts: ["support.servicenow.com"] },
  { name: "Ping Identity", source: "responsible-disclosure@pingidentity.com", hosts: ["support.pingidentity.com"] },
  { name: "N-able", source: "a5532a13-c4dd-4202-bef1-e0b8f2f8d12b", hosts: ["me.n-able.com"] },
  { name: "ConnectWise", source: "7d616e1a-3288-43b1-a0dd-0a65d3e70a49", hosts: [] },
  { name: "TeamViewer", source: "psirt@teamviewer.com", hosts: ["www.teamviewer.com"] },
  { name: "JetBrains", source: "cve@jetbrains.com", hosts: [] },
  { name: "GitHub", source: "product-cna@github.com", hosts: ["docs.github.com"] },
  { name: "QNAP", source: "security@qnapsecurity.com.tw", hosts: ["www.qnap.com"] },
  { name: "Synology", source: "security@synology.com", hosts: ["www.synology.com"] },
  { name: "Trend Micro", source: "security@trendmicro.com", hosts: ["success.trendmicro.com"] },
  { name: PLUGIN_VENDOR, source: "security@wordfence.com", hosts: ["www.wordfence.com"], plugins: true },
  { name: PLUGIN_VENDOR, source: "contact@wpscan.com", hosts: ["wpscan.com"], plugins: true },
  { name: PLUGIN_VENDOR, source: "audit@patchstack.com", hosts: ["patchstack.com"], plugins: true },
];

/** One maker's records changed in the window. NVD pages at 2,000. */
export function nvdQueryUrl(vendor: NvdVendor, now: Date, startIndex = 0, days = ADVISORY_WINDOW_DAYS): string {
  const p = new URLSearchParams({ sourceIdentifier: vendor.source, lastModStartDate: windowStart(now, days).toISOString(), lastModEndDate: now.toISOString() });
  if (startIndex > 0) p.set("startIndex", String(startIndex));
  return `${NVD_API}/cves/2.0?${p}`;
}

/**
 * The makers whose name in NVD has changed. NVD answers a name it doesn't know
 * with an empty list, which would read as "nothing new" for ever. Null when the
 * answer isn't NVD's list of names.
 */
export function unknownNvdVendors(doc: unknown): NvdVendor[] | null {
  if (!isObject(doc) || !Array.isArray(doc.sources)) return null;
  const known = new Set(doc.sources.filter(isObject).flatMap((s) => asArray(s.sourceIdentifiers)).filter((s): s is string => typeof s === "string").map((s) => s.toLowerCase()));
  return NVD_VENDORS.filter((v) => !known.has(v.source.toLowerCase()));
}

/** What a weakness is called in a title, in words vulnKinds.ts knows. */
const WEAKNESS: Array<[string, string[]]> = [
  ["SQL Injection", ["89"]],
  ["Command Injection", ["77", "78"]],
  ["Code Injection", ["94", "95", "96", "1336"]],
  ["Deserialization", ["502"]],
  ["Cross-Site Scripting", ["79"]],
  ["Request Forgery", ["352", "918"]],
  ["Path Traversal", ["22", "23", "24", "35", "36"]],
  ["Unrestricted File Upload", ["434"]],
  ["Hard-Coded Credentials", ["259", "321", "798", "1392"]],
  ["Buffer Overflow", ["119", "120", "121", "122", "131", "190"]],
  ["Out-of-Bounds Write", ["787"]],
  ["Out-of-Bounds Read", ["125"]],
  ["Use-After-Free", ["415", "416"]],
  ["Type Confusion", ["843"]],
  ["Authentication Bypass", ["287", "288", "290", "294", "303", "305", "306", "1390"]],
  ["Privilege Escalation", ["250", "266", "269"]],
  ["Improper Authorization", ["284", "285", "639", "732", "862", "863"]],
  ["Information Disclosure", ["200", "497", "522"]],
  ["Uncontrolled Resource Consumption", ["400", "770"]],
];
const WEAKNESS_NAMES = new Map<string, string>(WEAKNESS.flatMap(([name, ids]) => ids.map((id): [string, string] => [`CWE-${id}`, name])));

type Affected = { product: string; versions: Array<{ version: string; before: string | null; upTo: string | null; /** It has an end, in a form we can't use ("7.0.*"). */ open: boolean }>; fixed: string[] };
const VERSION_RE = /^v?\d[\w.+()-]{0,39}$/;

function affectedIn(cve: Record<string, unknown>, vendor: NvdVendor): Affected[] {
  const out: Affected[] = [];
  for (const a of asArray(cve.affected).filter(isObject).flatMap((x) => asArray(x.affectedData)).filter(isObject)) {
    const product = productName(a.product, vendor);
    if (!product) continue;
    const bound = (v: unknown) => (typeof v === "string" && VERSION_RE.test(v.trim()) ? v.trim() : null);
    const listed = asArray(a.versions).filter(isObject);
    const hit = listed.filter((v) => v.status === "affected");
    const versions = hit.map((v) => ({ version: plainText(v.version, 80), before: bound(v.lessThan), upTo: bound(v.lessThanOrEqual), open: Boolean(v.lessThan || v.lessThanOrEqual) }));
    // "Before X" means X has the fix. Some makers list the fixed versions instead: F5 as changes within a
    // range, Mozilla as the only ones not affected. "Up to X" doesn't say which version has it.
    const changed = hit.flatMap((v) => asArray(v.changes)).filter(isObject).filter((c) => c.status === "unaffected").map((c) => bound(c.at));
    const clear = hit.length === 0 && a.defaultStatus !== "unaffected" ? listed.filter((v) => v.status === "unaffected").map((v) => bound(v.version)) : [];
    const fixed = names([...versions.map((v) => v.before), ...changed, ...clear]);
    // A product listed only as unaffected isn't one of them.
    if (versions.length === 0 && (a.defaultStatus === "unaffected" || (clear.length === 0 && a.defaultStatus !== "affected"))) continue;
    out.push({ product, versions, fixed });
  }
  return out;
}

/** "SMA1000" → "SonicWall SMA1000". A plugin says that it is one. */
function productName(value: unknown, vendor: NvdVendor): string | null {
  const name = plainText(value, 80);
  if (!name || /^(?:n\/a|unknown)$/i.test(name)) return null;
  if (vendor.plugins) return /wordpress plugin$/i.test(name) ? name : `${name} (WordPress plugin)`;
  const maker = vendor.short ?? vendor.name;
  return name.toLowerCase().startsWith(maker.toLowerCase()) ? name : `${maker} ${name}`;
}

/** "Chrome before 158.0.8127.107", "FortiWeb 8.0.2 to 8.0.5", or the version as written. */
function versionLine(product: string, v: Affected["versions"][number]): string {
  if (v.before) return `${product} before ${v.before}`;
  if (v.upTo) return VERSION_RE.test(v.version) && v.version !== "0" && v.version !== v.upTo ? `${product} ${v.version} to ${v.upTo}` : `${product} up to ${v.upTo}`;
  if (v.open) return VERSION_RE.test(v.version) && v.version !== "0" ? `${product} from ${v.version}` : product;
  return /\d/.test(v.version) && v.version !== "0" ? `${product} ${v.version}` : product;
}

function fixesFor(affected: Affected[]): AdvisoryFix[] {
  const by = new Map<string, string[]>();
  for (const a of affected) for (const v of a.fixed) by.set(v, [...(by.get(v) ?? []), a.product]);
  return [...by].slice(0, MAX_FIXES).map(([build, products]) => ({ kb: null, build, restart: null, products: names(products) }));
}

/** "Apple iOS and iPadOS, macOS and 3 more": the maker is only named once. */
function productLabel(products: string[], vendor: NvdVendor): string | null {
  if (products.length < 2) return products[0] ?? null;
  const [first, second, ...rest] = products;
  const maker = vendor.short ?? vendor.name;
  const short = second.startsWith(`${maker} `) ? second.slice(maker.length + 1) : second;
  return plainText(`${first}, ${short}${rest.length > 0 ? ` and ${rest.length} more` : ""}`, 160);
}

/** CISA lists it, or CISA's own assessment of it says exploitation is active. */
function exploitedPerCisa(cve: Record<string, unknown>, metrics: Record<string, unknown>): boolean {
  if (typeof cve.cisaExploitAdd === "string") return true;
  return Object.entries(metrics)
    .filter(([k]) => k.startsWith("ssvc"))
    .flatMap(([, v]) => asArray(v))
    .map((m) => (isObject(m) ? m.ssvcData : null))
    .filter(isObject)
    .some((d) => /cisa/i.test(String(d.role)) && asArray(d.options).some((o) => isObject(o) && String(o.exploitation).toLowerCase() === "active"));
}

type Score = { score: number; vector: string | null };
function scoresIn(metrics: Record<string, unknown>): Score[] {
  return Object.entries(metrics)
    .filter(([k]) => /^cvssMetricV[34]/.test(k))
    .flatMap(([, v]) => asArray(v))
    .map((m) => (isObject(m) ? m.cvssData : null))
    .filter(isObject)
    .flatMap((d) => (typeof d.baseScore === "number" && d.baseScore >= 0 && d.baseScore <= 10 ? [{ score: d.baseScore, vector: typeof d.vectorString === "string" ? d.vectorString.slice(0, 200) : null }] : []))
    .sort((a, b) => b.score - a.score);
}

export type NvdPage = { candidates: AdvisoryCandidate[]; read: number; total: number; problem: string | null };

/** The candidates in one answer from NVD, or a problem when it isn't one we recognise. */
export function parseNvdPage(doc: unknown, vendor: NvdVendor, now: Date): NvdPage {
  const page: NvdPage = { candidates: [], read: 0, total: 0, problem: null };
  if (!isObject(doc) || !Array.isArray(doc.vulnerabilities) || typeof doc.totalResults !== "number") return { ...page, problem: "not a list of CVEs" };
  page.read = doc.vulnerabilities.length;
  page.total = doc.totalResults;
  const oldest = windowStart(now, NVD_PUBLISHED_WITHIN_DAYS);
  let understood = 0;
  for (const entry of doc.vulnerabilities) {
    const cve = isObject(entry) && isObject(entry.cve) ? entry.cve : null;
    const cveId = typeof cve?.id === "string" ? cve.id.trim().toUpperCase() : "";
    const published = parseFeedDate(cve?.published);
    if (!cve || !CVE_ID_RE.test(cveId) || !published || !isObject(cve.metrics)) continue;
    understood++;
    if (published < oldest || cve.vulnStatus === "Rejected") continue;

    const exploited = exploitedPerCisa(cve, cve.metrics);
    const scores = scoresIn(cve.metrics);
    const remote = scores.find((s) => s.score >= CRITICAL_SCORE && isRemoteUnauthenticated(s.vector));
    const signal: AdvisorySignal | null = exploited ? "exploited" : remote ? "critical" : null;
    if (!signal) continue;

    const top = remote ?? scores[0] ?? null;
    const affected = affectedIn(cve, vendor);
    const products = names(affected.map((a) => a.product));
    const product = productLabel(products, vendor);
    const lines = names(affected.flatMap((a) => (a.versions.length > 0 ? a.versions.map((v) => versionLine(a.product, v)) : [a.product])));
    const cwes = names(asArray(cve.weaknesses).filter(isObject).flatMap((w) => asArray(w.description)).map((d) => (isObject(d) ? d.value : null))).filter((c) => CWE_RE.test(c)).slice(0, 10);
    const weakness = cwes.map((c) => WEAKNESS_NAMES.get(c)).find(Boolean);
    const links = asArray(cve.references).map((r) => (isObject(r) && typeof r.url === "string" ? r.url : "")).filter((u) => u.length <= 500);
    const own = links.find((u) => vendor.hosts.some((h) => onVendorHost(u, h, /^\/./)));
    page.candidates.push({
      feed: "nvd",
      vendor: vendor.name,
      key: cveId,
      cveId,
      title: product ? `${product}${weakness ? ` ${weakness}` : ""} Vulnerability` : `${cveId} (${vendor.name})`,
      product,
      score: top?.score ?? null,
      exploited,
      signal,
      severity: severityFor(top?.score ?? null),
      disclosedAt: day(published),
      source: { url: own ?? nvdCveUrl(cveId), title: own ? `${vendor.plugins ? "Security researchers" : vendor.name}: ${cveId}` : `National Vulnerability Database: ${cveId}` },
      facts: {
        ...NO_FACTS,
        vector: cleanVector(top?.vector ?? null),
        cwes,
        affected: lines.slice(0, MAX_AFFECTED),
        affectedTotal: lines.length,
        fixes: fixesFor(affected),
        revisedAt: parseFeedDate(cve.lastModified)?.toISOString() ?? null,
      },
    });
  }
  // An empty answer is a real one. A full one with nothing readable in it is a changed format.
  if (page.read > 0 && understood === 0) page.problem = "a list of CVEs in a format we don't recognise";
  return page;
}
