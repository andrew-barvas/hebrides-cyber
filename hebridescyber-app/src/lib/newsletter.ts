// Builds the daily cyber security blog post. Grounded primarily in REAL
// external events — the CISA Known Exploited Vulnerabilities catalog, recent
// high-severity CVEs from NVD, and real breach/incident coverage from
// established security news RSS feeds — with the product's own aggregate
// scan stats as a secondary, supporting section, not the main structure.
// Runs daily now (see .github/workflows/daily-blog.yml), not weekly — this
// file used to be "weekly stats first, KEV as a bonus section"; it's now
// "real recent events first, our own stats as a closer."
//
// Same finding-severity vocabulary used throughout src/lib/scanners/ drives
// the stats section; the AI prompt (if Azure OpenAI is configured) is
// grounded in the same real, fetched data — never asked to invent an
// incident. Falls back to a deterministic templated post (still built from
// the real fetched data, just without AI prose) if Azure OpenAI isn't
// configured — a post should never fail to publish just because a model
// call did. An AI-written post is marked aiWritten, and blogPublishGuard.ts
// keeps it as a draft until a person approves it. Every external fetch (CISA, NVD, RSS feeds) follows the same
// contract: any failure degrades to an empty result, never a thrown error,
// so one dead source can't block publishing.
import type { SupabaseClient } from "@supabase/supabase-js";
import { publicFindingTitle } from "./blogSafety";
import { briefTitle, isDigest, leadParagraph, longDate, notYetCovered, tidyExcerpt, toStories, whatToDo, type Story } from "./briefWriting";
import { readAllById } from "./pagedRead";
import { DETECTABLE_TECHNOLOGIES } from "./scanners/fingerprint";
import { escapeHtml } from "./email";
import { advisoryUrl, firstSentence } from "./threatWatch/advisoryText";
import type { AdvisoryLink } from "./threatWatch/publicAdvisories";

export type NewsletterPost = {
  slug: string;
  title: string;
  excerpt: string;
  body: string;
  /** True when the AI wrote the body, false when it is the template's. */
  aiWritten: boolean;
};

type AggregateStats = {
  totalScans: number;
  findingsBySeverity: Record<string, number>;
  topFindingTitles: Array<{ title: string; count: number }>;
};

// ---------------------------------------------------------------------------
// CISA Known Exploited Vulnerabilities
// ---------------------------------------------------------------------------

/** One entry from CISA's Known Exploited Vulnerabilities catalog. */
export type KevEntry = {
  cveId: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  shortDescription: string;
  dateAdded: string;
  dueDate: string | null;
};

/** A KEV entry paired with the fingerprint.ts technology name it matches, if any. */
export type KevMatch = {
  entry: KevEntry;
  matchedTech: string | null;
};

const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

/**
 * Fetches CISA's Known Exploited Vulnerabilities catalog and returns entries
 * added to the catalog within the last `daysBack` days. Free, no-auth,
 * structured JSON, updated as CISA confirms real-world exploitation of
 * specific CVEs.
 *
 * Never throws — matches this file's never-fails-to-publish contract. Any
 * network error, non-OK response, or malformed payload degrades to an
 * empty array rather than blocking generation.
 */
export async function fetchRecentKevEntries(daysBack = 7, asOf: number = Date.now()): Promise<KevEntry[]> {
  try {
    const res = await fetch(CISA_KEV_URL, { signal: AbortSignal.timeout(10_000) });
    if (!res.ok) return [];

    const json = (await res.json()) as {
      vulnerabilities?: Array<{
        cveID?: string;
        vendorProject?: string;
        product?: string;
        vulnerabilityName?: string;
        shortDescription?: string;
        dateAdded?: string;
        dueDate?: string;
      }>;
    };

    const cutoff = asOf - daysBack * 24 * 60 * 60 * 1000;

    return (json.vulnerabilities ?? [])
      .filter((v) => {
        if (!v.dateAdded) return false;
        const added = Date.parse(v.dateAdded);
        return !Number.isNaN(added) && added >= cutoff && added <= asOf;
      })
      .map((v) => ({
        cveId: v.cveID ?? "Unknown CVE",
        vendorProject: v.vendorProject ?? "Unknown vendor",
        product: v.product ?? "Unknown product",
        vulnerabilityName: v.vulnerabilityName ?? "Unnamed vulnerability",
        shortDescription: v.shortDescription ?? "",
        dateAdded: v.dateAdded ?? "",
        dueDate: v.dueDate || null,
      }));
  } catch {
    return [];
  }
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// A handful of fingerprint.ts technology names are ambiguous by themselves —
// "Apache" detects the Apache HTTP Server (httpd) specifically via the
// Server response header, but the Apache Software Foundation also ships
// many unrelated products (Tomcat, Struts, Kafka, ActiveMQ, ...) that share
// the "Apache" name in KEV's vendorProject field without being httpd at
// all. Confirmed live against the real KEV feed: a "CVE-... Apache Tomcat"
// entry naively substring-matched "Apache" and would have falsely implied
// this product's Apache detection covers Tomcat vulnerabilities. Excluding
// these known non-httpd ASF projects avoids that overclaim.
const APACHE_NON_HTTPD_PROJECTS = [
  "tomcat",
  "struts",
  "kafka",
  "activemq",
  "camel",
  "solr",
  "spark",
  "hadoop",
  "cassandra",
  "airflow",
  "nifi",
  "ignite",
  "zookeeper",
  "cxf",
  "log4j",
  "shiro",
  "ofbiz",
];

/**
 * Cross-references KEV entries' vendor/product fields against the flat list
 * of technologies src/lib/scanners/fingerprint.ts can actually detect. A
 * match means we can honestly say "we detect this" in the post; no match
 * means the entry can still be mentioned for general awareness but must not
 * imply product coverage that doesn't exist.
 */
export function correlateKevWithFingerprint(entries: KevEntry[]): KevMatch[] {
  return entries.map((entry) => {
    const haystack = `${entry.vendorProject} ${entry.product}`;
    const productLower = entry.product.toLowerCase();

    const detects = (text: string) =>
      DETECTABLE_TECHNOLOGIES.find((name) => {
        if (!new RegExp(`\\b${escapeRegExp(name)}\\b`, "i").test(text)) return false;
        // "Apache" is ambiguous — only count it when the product isn't one
        // of the well-known non-httpd Apache Software Foundation projects
        // our fingerprint check has no way of distinguishing from httpd.
        if (name === "Apache" && APACHE_NON_HTTPD_PROJECTS.some((p) => productLower.includes(p))) {
          return false;
        }
        return true;
      });
    // The product first: "Vercel Next.js" is Next.js, not the Vercel host.
    const matchedTech = detects(entry.product) ?? detects(haystack) ?? null;

    return { entry, matchedTech };
  });
}

// ---------------------------------------------------------------------------
// NVD recent high-severity CVEs
// ---------------------------------------------------------------------------

export type NvdCve = {
  cveId: string;
  description: string;
  cvssScore: number | null;
  severity: string | null;
  published: string;
};

/**
 * Fetches recently *published* CVEs from NIST's National Vulnerability
 * Database, filtered to high/critical severity (CVSS >= 7.0) — NVD publishes
 * hundreds of CVEs a day and most are low-severity or affect software no
 * reader here runs, so this exists to cut that down to what's actually worth
 * a small business's attention. Free, no API key required at this call
 * volume (NVD's public rate limit is 5 requests/30s without a key — a daily
 * cron making one request is well inside that).
 *
 * Never throws, same degrade-to-empty contract as the rest of this file.
 */
type NvdMetrics = {
  cvssMetricV40?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
  cvssMetricV31?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
  cvssMetricV30?: Array<{ cvssData?: { baseScore?: number; baseSeverity?: string } }>;
  cvssMetricV2?: Array<{ cvssData?: { baseScore?: number } }>;
};

/**
 * Highest CVSS base score NVD lists for a CVE, across v4.0, v3.1, v3.0 and v2.
 * v4.0 has to be read: a CVE scored only under v4 used to look unscored and was
 * dropped, and the PHP2Shell flaws (October 2026) carry a v4.0 9.2 alongside
 * their v3.1 9.8. Taking the highest across all of them errs towards surfacing.
 */
export function extractCvssScore(metrics: NvdMetrics | undefined): { score: number | null; severity: string | null } {
  const candidates: Array<{ score: number; severity: string | null }> = [];
  for (const list of [metrics?.cvssMetricV40, metrics?.cvssMetricV31, metrics?.cvssMetricV30, metrics?.cvssMetricV2]) {
    for (const m of list ?? []) {
      const score = m.cvssData?.baseScore;
      if (typeof score === "number") candidates.push({ score, severity: (m.cvssData as { baseSeverity?: string }).baseSeverity ?? null });
    }
  }
  if (candidates.length === 0) return { score: null, severity: null };
  const best = candidates.reduce((a, b) => (b.score > a.score ? b : a));
  return { score: best.score, severity: best.severity ?? severityFromScore(best.score) };
}

type NvdResponse = {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      published?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      metrics?: NvdMetrics;
    };
  }>;
};

/** Parse an NVD 2.0 response into scored CVEs at or above `minScore`. */
export function parseNvdCves(json: NvdResponse, minScore = 7.0, includeUnscored = false): NvdCve[] {
  return (json.vulnerabilities ?? [])
    .map((v) => {
      const cve = v.cve;
      const { score, severity } = extractCvssScore(cve?.metrics);
      return {
        cveId: cve?.id ?? "",
        description: (cve?.descriptions ?? []).find((d) => d.lang === "en")?.value ?? "",
        cvssScore: score,
        severity,
        published: cve?.published ?? "",
      };
    })
    .filter((c) => c.cveId && (c.cvssScore === null ? includeUnscored : c.cvssScore >= minScore));
}

/**
 * Software a small business's website or office network is likely to run. A
 * CVE naming one of these is worth more to this audience than an unrelated
 * product with the same score: ten CVSS-10 entries in obscure products had
 * pushed the PHP2Shell flaws (9.8) out of a six-item list.
 */
const SMB_STACK_TERMS =
  /\b(php|wordpress|woocommerce|joomla|drupal|magento|shopify|apache|nginx|openssl|openssh|mysql|mariadb|postgres(?:ql)?|node\.js|next\.js|laravel|wp-|microsoft exchange|office 365|windows|fortinet|fortigate|citrix|sonicwall|palo alto|cisco|vpn|router|firewall|chrome|firefox|log4j|spring)\b/i;

/** File paths and names say nothing about what a product is ("/link/upgrade.php" isn't PHP itself). */
const withoutPaths = (text: string) => text.replace(/(^|\s)\.{0,2}\/\S+/g, " ").replace(/\b[\w-]+\.(?:php|so|cgi|aspx?|jsp|exe|dll)\b/gi, " ");

const namesCommonSoftware = (c: NvdCve) => SMB_STACK_TERMS.test(withoutPaths(c.description));

/** CVEs worth a reader's time: ones the news is reporting, or in software a small business is likely to run. */
export function relevantCves(cves: NvdCve[], news: NewsArticle[]): NvdCve[] {
  const cited = new Set(citedCveIds(news));
  return cves.filter((c) => cited.has(c.cveId) || namesCommonSoftware(c));
}

/** Sort key for a CVE: its score, plus a boost when it names common small-business software. */
export function cveRankScore(c: NvdCve): number {
  return (c.cvssScore ?? 0) + (namesCommonSoftware(c) ? 2.5 : 0);
}

/** De-duplicate by CVE id (keeping the highest score), most relevant first, capped. */
export function mergeNvdCves(lists: NvdCve[][], cap = 6): NvdCve[] {
  const byId = new Map<string, NvdCve>();
  for (const c of lists.flat()) {
    const existing = byId.get(c.cveId);
    if (!existing || (c.cvssScore ?? 0) > (existing.cvssScore ?? 0)) byId.set(c.cveId, c);
  }
  return [...byId.values()].sort((a, b) => cveRankScore(b) - cveRankScore(a)).slice(0, cap);
}

// NVD publishes hundreds of CVEs a day (495 in one 24 hours in October 2026) and
// returns them unsorted, 200 to a page. Reading the first page and sorting it
// meant a critical CVE was missed whenever it fell past the first 200 (PHP2Shell,
// CVE-2026-109618, was). NVD can filter by severity server-side, so ask for the
// severe ones directly. NVD allows one CVSS version filter per request, hence
// one request per entry here; without an API key the limit is 5 requests per
// 30 seconds, so they are spaced out.
const NVD_QUERIES: Array<{ param: string; label: string }> = [
  { param: "cvssV3Severity=CRITICAL", label: "v3 critical" },
  { param: "cvssV4Severity=CRITICAL", label: "v4 critical" },
  { param: "cvssV3Severity=HIGH", label: "v3 high" },
];
// NVD_PAUSE_MS overrides the spacing (tests set 0); with an NVD API key it could be shortened.
const nvdPauseMs = (): number => Number(process.env.NVD_PAUSE_MS ?? 6_500);

export async function fetchRecentHighSeverityCves(daysBack = 2, options: { pauseMs?: number; asOf?: number } = {}): Promise<NvdCve[]> {
  const pauseMs = options.pauseMs ?? nvdPauseMs();
  // asOf: a catch-up brief reads NVD as it stood at the end of the day it stands in for.
  const asOf = options.asOf ?? Date.now();
  const end = new Date(asOf);
  const start = new Date(asOf - daysBack * 24 * 60 * 60 * 1000);
  const lists: NvdCve[][] = [];

  for (let i = 0; i < NVD_QUERIES.length; i++) {
    if (i > 0 && pauseMs > 0) await new Promise((r) => setTimeout(r, pauseMs));
    try {
      const url =
        `https://services.nvd.nist.gov/rest/json/cves/2.0` +
        `?pubStartDate=${encodeURIComponent(start.toISOString())}` +
        `&pubEndDate=${encodeURIComponent(end.toISOString())}` +
        `&${NVD_QUERIES[i].param}&resultsPerPage=100`;
      const res = await fetch(url, {
        signal: AbortSignal.timeout(15_000),
        headers: { "User-Agent": "HebridesCyberBot/1.0 (+https://hebridescyber.co.uk)" },
      });
      // One failed query costs that slice only; the others still count.
      if (!res.ok) continue;
      lists.push(parseNvdCves((await res.json()) as NvdResponse));
    } catch {
      continue;
    }
  }
  return mergeNvdCves(lists);
}

/** CVE ids named in the titles and summaries of news items, upper-cased, de-duplicated, in first-seen order. */
export function citedCveIds(news: NewsArticle[]): string[] {
  const ids: string[] = [];
  for (const n of news) {
    for (const id of `${n.title} ${n.summary}`.match(/CVE-\d{4}-\d{4,}/gi) ?? []) {
      const upper = id.toUpperCase();
      if (!ids.includes(upper)) ids.push(upper);
    }
  }
  return ids;
}

/**
 * Look up specific CVEs by id. Used for CVEs the news is already talking about:
 * ranking CVEs by score alone filled the list with unrelated CVSS 10.0 entries
 * and left out the widely reported PHP2Shell flaws (9.8), so a CVE a reputable
 * outlet names is added regardless of its score or whether NVD has scored it.
 * Never throws; a failed lookup is just absent.
 */
export async function fetchCvesByIds(ids: string[], options: { pauseMs?: number } = {}): Promise<NvdCve[]> {
  const pauseMs = options.pauseMs ?? nvdPauseMs();
  const out: NvdCve[] = [];
  for (let i = 0; i < ids.length; i++) {
    if (pauseMs > 0) await new Promise((r) => setTimeout(r, pauseMs));
    try {
      const res = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(ids[i])}`, {
        signal: AbortSignal.timeout(15_000),
        headers: { "User-Agent": "HebridesCyberBot/1.0 (+https://hebridescyber.co.uk)" },
      });
      if (!res.ok) continue;
      out.push(...parseNvdCves((await res.json()) as NvdResponse, 0, true));
    } catch {
      continue;
    }
  }
  return out;
}

/** The score-ranked list, with CVEs the news cites placed first and the whole list capped. */
export function withCitedCves(ranked: NvdCve[], cited: NvdCve[], cap = 8): NvdCve[] {
  const citedIds = new Set(cited.map((c) => c.cveId));
  return [...cited, ...ranked.filter((c) => !citedIds.has(c.cveId))].slice(0, cap);
}

async function attachCitedCves(nvdCves: NvdCve[], news: NewsArticle[]): Promise<NvdCve[]> {
  const known = new Set(nvdCves.map((c) => c.cveId));
  const cited = citedCveIds(news).slice(0, 4);
  // Already in the list: keep, but move to the front as "cited".
  const alreadyHave = nvdCves.filter((c) => cited.includes(c.cveId));
  const missing = cited.filter((id) => !known.has(id)).slice(0, 3);
  const fetched = missing.length > 0 ? await fetchCvesByIds(missing) : [];
  return withCitedCves(nvdCves, [...fetched, ...alreadyHave]);
}

function severityFromScore(score: number): string {
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  return "LOW";
}

// ---------------------------------------------------------------------------
// Real breach/incident news via RSS
// ---------------------------------------------------------------------------

export type NewsArticle = {
  title: string;
  link: string;
  source: string;
  publishedAt: string;
  summary: string;
  /** "status" for a cloud provider's own incident feed; absent or "news" for articles. */
  kind?: "news" | "status";
};

// Deliberately not a huge list — a handful of established, high-signal
// security news sources rather than a broad scrape. Each publishes a
// standard RSS 2.0 feed with no auth required.
const SECURITY_NEWS_FEEDS: Array<{ name: string; url: string }> = [
  { name: "The Hacker News", url: "https://feeds.feedburner.com/TheHackersNews" },
  { name: "BleepingComputer", url: "https://www.bleepingcomputer.com/feed/" },
  { name: "Krebs on Security", url: "https://krebsonsecurity.com/feed/" },
  { name: "SecurityWeek", url: "https://www.securityweek.com/feed/" },
  { name: "Help Net Security", url: "https://www.helpnetsecurity.com/feed/" },
  { name: "The Register (security)", url: "https://www.theregister.com/security/headlines.atom" },
];

// Official cloud status feeds. A multi-hour Google Cloud outage that took down UK
// banks and public services (20 October 2026) was missed entirely because the
// pipeline only read vulnerability and breach news. These are the providers'
// own incident feeds, so the post can cite the primary source.
const CLOUD_STATUS_FEEDS: Array<{ name: string; url: string }> = [
  { name: "Google Cloud status", url: "https://status.cloud.google.com/en/feed.atom" },
  { name: "Azure status", url: "https://azure.status.microsoft/en-gb/status/feed/" },
  { name: "AWS status", url: "https://status.aws.amazon.com/rss/all.rss" },
];

function extractTag(block: string, tag: string): string | null {
  const match = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i").exec(block);
  return match ? match[1].trim() : null;
}

function stripCdata(s: string): string {
  return s.replace(/^<!\[CDATA\[/, "").replace(/\]\]>$/, "").trim();
}

function stripHtmlTags(s: string): string {
  return s.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

function decodeXmlEntities(s: string): string {
  return s
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#(?:x([0-9a-f]{1,6})|(\d{1,7}));/gi, (whole, hex?: string, dec?: string) => {
      const code = hex ? parseInt(hex, 16) : Number(dec);
      return code > 31 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    })
    .replace(/&nbsp;/g, " ");
}

/**
 * Minimal, dependency-free feed item extractor for RSS 2.0 (`<item>`) and Atom
 * (`<entry>`) — regex-based rather than pulling in an XML parsing library,
 * matching this codebase's established preference (see action/index.js's
 * header comment for the same reasoning applied to the packaged GitHub
 * Action). Good enough for the small, stable set of well-formed feeds this
 * queries; a malformed or unexpected item is simply skipped rather than
 * throwing. Atom was added for Google Cloud's status feed.
 */
/** asOf (catch-up briefs only): keep items from the daysBack days before it, and none after it. */
export function parseFeedItems(xml: string, sourceName: string, daysBack: number, kind: "news" | "status" = "news", asOf?: number): NewsArticle[] {
  const items: NewsArticle[] = [];
  const cutoff = (asOf ?? Date.now()) - daysBack * 24 * 60 * 60 * 1000;
  const itemRegex = /<(item|entry)(?:\s[^>]*)?>([\s\S]*?)<\/\1>/g;

  let match: RegExpExecArray | null;
  while (items.length < 20 && (match = itemRegex.exec(xml)) !== null) {
    const isAtom = match[1] === "entry";
    const block = match[2];
    const rawTitle = extractTag(block, "title");
    const rawDate = isAtom ? (extractTag(block, "updated") ?? extractTag(block, "published")) : extractTag(block, "pubDate");
    const rawBody = isAtom ? (extractTag(block, "summary") ?? extractTag(block, "content")) : extractTag(block, "description");
    const rawLink = isAtom ? (/<link\b[^>]*\bhref="([^"]+)"/i.exec(block)?.[1] ?? null) : extractTag(block, "link");

    if (!rawTitle || !rawDate) continue;

    const published = Date.parse(rawDate);
    if (Number.isNaN(published) || published < cutoff) continue;
    if (asOf !== undefined && published > asOf) continue;

    items.push({
      title: decodeXmlEntities(stripCdata(rawTitle)),
      link: rawLink ? decodeXmlEntities(stripCdata(rawLink)) : "",
      source: sourceName,
      publishedAt: new Date(published).toISOString(),
      summary: rawBody ? tidyExcerpt(decodeXmlEntities(stripHtmlTags(stripCdata(rawBody))), 300) : "",
      kind,
    });
  }

  return items;
}

async function fetchOneFeed(name: string, url: string, daysBack: number, kind: "news" | "status", asOf?: number): Promise<NewsArticle[]> {
  try {
    const res = await fetch(url, {
      signal: AbortSignal.timeout(10_000),
      headers: { "User-Agent": "HebridesCyberBot/1.0 (+https://hebridescyber.co.uk)" },
    });
    if (!res.ok) return [];
    const xml = await res.text();
    return parseFeedItems(xml, name, daysBack, kind, asOf);
  } catch {
    return [];
  }
}

const SEVERE_TERMS = /\b(zero-day|0-day|actively exploited|exploited in the wild|remote code execution|rce|unauthenticated|critical|emergency|ransomware|supply[- ]chain|data breach|breach|leaked)\b/i;
const OUTAGE_TERMS = /\b(outage|disruption|degraded|unavailable|multiple services|service health)\b/i;
/** Status-feed entries that mean nothing happened (AWS publishes these routinely). */
const ROUTINE_STATUS = /operating normally|no issues|informational message/i;

/**
 * How much a story deserves a place in a capped list. The old behaviour was
 * newest-first, so a major story from yesterday lost its slot to eight minor
 * items from today. CVE ids, exploitation/RCE language and real outages now
 * count for more than recency; recency is only a tie-breaker and a small boost.
 * Returns a negative score for routine status noise so it is dropped.
 */
export function scoreNewsArticle(a: NewsArticle, now: number = Date.now()): number {
  const text = `${a.title} ${a.summary}`;
  if (a.kind === "status" && ROUTINE_STATUS.test(text)) return -1;
  let score = 0;
  const cves = new Set(text.match(/CVE-\d{4}-\d{4,}/gi) ?? []);
  score += Math.min(cves.size, 3) * 3;
  if (SEVERE_TERMS.test(text)) score += 3;
  if (a.kind === "status") score += 5 + (OUTAGE_TERMS.test(text) ? 2 : 0);
  else if (OUTAGE_TERMS.test(text)) score += 2;
  const ageHours = (now - Date.parse(a.publishedAt)) / 3_600_000;
  if (ageHours < 24) score += 2;
  else if (ageHours < 48) score += 1;
  return score;
}

/**
 * Cloud status entries one post may cite. Every non-routine status entry
 * outscores ordinary news (the boost that makes a real outage surface), and the
 * three feeds post minor regional incidents most days, so without a limit they
 * could fill nine of ten slots.
 */
export const MAX_STATUS_ITEMS = 2;

/** Highest-scoring first (ties newest first), de-duplicated by normalised title, routine status noise dropped, capped. */
export function rankNews(articles: NewsArticle[], cap: number, now: number = Date.now()): NewsArticle[] {
  const scored = articles
    .map((a) => ({ a, score: scoreNewsArticle(a, now) }))
    .filter((x) => x.score >= 0)
    .sort((x, y) => y.score - x.score || Date.parse(y.a.publishedAt) - Date.parse(x.a.publishedAt));

  const seen = new Set<string>();
  const ranked: NewsArticle[] = [];
  let statusItems = 0;
  for (const { a } of scored) {
    const key = a.title.toLowerCase().replace(/[^a-z0-9]/g, "");
    if (seen.has(key)) continue;
    if (a.kind === "status" && statusItems >= MAX_STATUS_ITEMS) continue;
    seen.add(key);
    if (a.kind === "status") statusItems++;
    ranked.push(a);
  }
  return ranked.slice(0, cap);
}

/**
 * Fetches recent items across all configured security-news and cloud-status
 * feeds, then keeps the ones that matter most (rankNews) rather than just the
 * newest. One dead feed never blocks the others — Promise.allSettled.
 */
export async function fetchRecentSecurityNews(daysBack = 3, cap = 10, asOf?: number): Promise<NewsArticle[]> {
  const results = await Promise.allSettled([
    ...SECURITY_NEWS_FEEDS.map((f) => fetchOneFeed(f.name, f.url, daysBack, "news", asOf)),
    // Status feeds: at most three entries each, so a chatty feed can't flood the list.
    ...CLOUD_STATUS_FEEDS.map((f) => fetchOneFeed(f.name, f.url, daysBack, "status", asOf).then((items) => items.slice(0, 3))),
  ]);
  const articles = results.flatMap((r) => (r.status === "fulfilled" ? r.value : []));
  return rankNews(articles, cap, asOf ?? Date.now());
}

// ---------------------------------------------------------------------------
// Own product stats — supporting section, not the main structure
// ---------------------------------------------------------------------------

/** Scan results per page: each can hold hundreds of findings. */
const RESULTS_PER_PAGE = 200;

/**
 * Tallies the past 7 days of scan_results by severity and title, a page at a
 * time, so only the ids are kept. Throws on a failed read: these figures are
 * published, and part of a week would read as the whole of it.
 */
export async function collectRecentScanStats(supabaseAdmin: SupabaseClient, asOf?: number): Promise<AggregateStats> {
  const since = new Date((asOf ?? Date.now()) - 7 * 24 * 60 * 60 * 1000).toISOString();

  const findingsBySeverity: Record<string, number> = {};
  const titleCounts = new Map<string, number>();

  const tally = (findings: unknown) => {
    for (const f of Array.isArray(findings) ? (findings as Array<{ severity: string; title: string }>) : []) {
      findingsBySeverity[f.severity] = (findingsBySeverity[f.severity] ?? 0) + 1;
      // Only titles a public post may show: none naming a customer's site, no tool names, no noise.
      const title = publicFindingTitle(f.title ?? "");
      if (title) titleCounts.set(title, (titleCounts.get(title) ?? 0) + 1);
    }
  };

  const read = await readAllById<{ id: string }>(async (after) => {
    let query = supabaseAdmin.from("scan_results").select("id, findings:results->findings").gte("created_at", since);
    if (asOf !== undefined) query = query.lte("created_at", new Date(asOf).toISOString());
    if (after) query = query.gt("id", after);
    const { data, error } = await query.order("id", { ascending: true }).limit(RESULTS_PER_PAGE);
    const page = (data ?? []) as Array<{ id: string; findings: unknown }>;
    for (const row of page) tally(row.findings);
    return { data: page.map((row) => ({ id: row.id })), error };
  });
  if (!read.ok) throw new Error(`Could not read the week's scan results: ${read.error.message}`);

  const topFindingTitles = [...titleCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([title, count]) => ({ title, count }));

  return { totalScans: read.rows.length, findingsBySeverity, topFindingTitles };
}

// ---------------------------------------------------------------------------
// Post generation
// ---------------------------------------------------------------------------

/**
 * Daily cyber security blog (.github/workflows/daily-blog.yml) — today's/
 * last couple of days' real events: news, freshly-published high-severity
 * CVEs, and any new KEV entries. Distinct from the weekly newsletter below,
 * not a replacement for it — narrower lookback window, day-by-day framing.
 */
export async function generateDailyBlogPost(
  supabaseAdmin: SupabaseClient,
  options: { date?: string; catchUp?: boolean; newAdvisories?: AdvisoryLink[]; recentPosts?: RecentPost[] } = {}
): Promise<NewsletterPost> {
  // date: the day this brief is for (the script works it out once, so a run that crosses midnight
  // can't check one day's slug and write the next). catchUp: that day has passed, so every source is
  // read as it stood at the end of it, and the post says it was written later.
  const dateLabel = options.date ?? new Date().toISOString().slice(0, 10);
  const catchUpDate = options.catchUp ? dateLabel : undefined;
  const asOf = catchUpDate ? Date.parse(`${catchUpDate}T23:59:59Z`) : undefined;

  const [stats, kevEntries, rankedCves, allNews] = await Promise.all([
    collectRecentScanStats(supabaseAdmin, asOf),
    fetchRecentKevEntries(7, asOf), // KEV entries are sparse day-to-day; keep a wider net so a real one isn't missed
    // Two days, not one: the run time drifts, and a one-day window left gaps a CVE could fall through.
    fetchRecentHighSeverityCves(2, { asOf }),
    fetchRecentSecurityNews(3, 25, asOf), // more than one post needs, so there is enough left once repeats go
  ]);
  // The sources cover several days, so without this each story ran for three briefs in a row.
  const recentPosts = options.recentPosts ?? [];
  const recentBodies = recentPosts.map((p) => p.body);
  const news = notYetCovered(allNews.filter((a) => !isDigest(a.title)), (a) => a.link, recentBodies, 3).slice(0, 10);
  const nvdCves = notYetCovered(relevantCves(await attachCitedCves(rankedCves, news), news), (c) => c.cveId, recentBodies, 0);
  const kevMatches = notYetCovered(correlateKevWithFingerprint(kevEntries), (m) => m.entry.cveId, recentBodies, 0);
  const stories = storiesFor(news, kevMatches);

  const slug = dailyBriefSlug(dateLabel);

  const hasRealEventContent = kevMatches.length > 0 || nvdCves.length > 0 || news.length > 0;
  const { text: drafted, aiWritten } = await draftBody(stats, kevMatches, nvdCves, news, stories, "daily", catchUpDate);
  const briefBody = catchUpDate ? `${catchUpNote(catchUpDate, new Date().toISOString().slice(0, 10))}\n\n${drafted}` : drafted;
  // Our own advisories first published the day before: fixed text, never passed to the AI.
  const advisories = newAdvisoriesSection(options.newAdvisories ?? []);
  const body = advisories ? `${briefBody.trimEnd()}\n\n${advisories}` : briefBody;
  const title = briefTitle(stories, { date: dateLabel, recent: recentPosts.map((p) => p.title), quiet: !hasRealEventContent });

  const excerpt = hasRealEventContent
    ? leadParagraph(stories) || `The security stories and new software flaws worth knowing about on ${longDate(dateLabel)}.`
    : catchUpDate
      ? `Catch-up brief for ${dateLabel}: no new exploited or high-severity vulnerabilities that day.`
      : `A quiet day for major security news — here's how our own customers' sites are doing instead.`;

  return { slug, title, excerpt, body, aiWritten };
}

/** A post already published, as far as the next one needs to know. */
export type RecentPost = { title: string; body: string };

/** The last few daily briefs before a date. Best-effort: without them the new brief may repeat a story. */
export async function loadRecentBriefs(db: SupabaseClient, date: string, count = 3): Promise<RecentPost[]> {
  const { data, error } = await db
    .from("blog_posts")
    .select("title, body")
    .eq("status", "published")
    .like("slug", "cyber-brief-%")
    .lt("slug", dailyBriefSlug(date))
    .order("slug", { ascending: false })
    .limit(count);
  if (error) {
    console.warn("Couldn't read recent briefs, so this one may repeat a story:", error.message);
    return [];
  }
  return ((data ?? []) as Array<{ title: string; body: string | null }>).map((p) => ({ title: p.title, body: p.body ?? "" }));
}

/** What the post can say in our own words: the news it lists, then flaws CISA says are being exploited in software we detect. */
function storiesFor(news: NewsArticle[], kevMatches: KevMatch[]): Story[] {
  const known = kevMatches.flatMap((m): Story[] => (m.matchedTech ? [{ name: m.matchedTech, kind: "attacked", several: false }] : []));
  return toStories(news.slice(0, NEWS_LISTED), known.slice(0, 2));
}

export const dailyBriefSlug = (date: string): string => `cyber-brief-${date}`;

/**
 * The brief's "New from Hebrides Cyber" section: one linked bullet per public advisory, with its first
 * sentence (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md). Empty when there is
 * nothing new, so the brief leaves the section out.
 */
export function newAdvisoriesSection(items: AdvisoryLink[]): string {
  if (items.length === 0) return "";
  // Curator text shows as typed: HTML escaped like the other sections, then Markdown marks and the
  // parts that make a bare link live turned into character references, which Markdown leaves alone.
  const reference = (chars: string) => [...chars].map((c) => `&#${c.charCodeAt(0)};`).join("");
  const escape = (text: string) =>
    escapeHtml(text)
      .replace(/[\\`*_[\]~]/g, reference)
      .replace(/:(?=\/\/)|(?<=www)\./gi, reference);
  return ["## New from Hebrides Cyber", "", ...items.map((a) => `- [${escape(a.name)}](${advisoryUrl(a.slug)}): ${escape(firstSentence(a.summary))}`)].join("\n");
}

/** The whole UTC day before a brief's date (YYYY-MM-DD), as [from, to). */
export function previousUtcDay(date: string): { fromIso: string; toIso: string } {
  const to = Date.parse(`${date}T00:00:00.000Z`);
  return { fromIso: new Date(to - 86_400_000).toISOString(), toIso: new Date(to).toISOString() };
}

/** The line a catch-up brief opens with, so a reader knows it was written after the day it covers. */
export function catchUpNote(date: string, writtenOn: string): string {
  return (
    `*Catch-up brief: our scheduled run missed ${date}, so we wrote this on ${writtenOn} from the ` +
    `vulnerability data as it stood at the end of ${date}. News feeds only keep a few days of stories, ` +
    `so news from that day may be missing.*`
  );
}

/** Catch-ups reach back at most this far: NVD and KEV keep their history, but older news is long gone. */
export const MAX_CATCH_UP_DAYS = 60;

/**
 * Which day a daily-brief run is for. Empty input means today (UTC, as the slugs always have been).
 * A date before today is a catch-up. Throws on a malformed, impossible, future or too-old date, so a
 * typo in the workflow's input fails the run instead of publishing the wrong day.
 */
export function resolveBriefDate(input: string | undefined, now: Date): { date: string; catchUp: boolean } {
  const today = now.toISOString().slice(0, 10);
  const value = (input ?? "").trim();
  if (!value) return { date: today, catchUp: false };
  const parsed = Date.parse(`${value}T00:00:00Z`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || Number.isNaN(parsed) || new Date(parsed).toISOString().slice(0, 10) !== value) {
    throw new Error(`Not a date in YYYY-MM-DD form: "${value}"`);
  }
  if (value > today) throw new Error(`${value} is in the future`);
  if (Date.parse(`${today}T00:00:00Z`) - parsed > MAX_CATCH_UP_DAYS * 24 * 60 * 60 * 1000) {
    throw new Error(`${value} is more than ${MAX_CATCH_UP_DAYS} days ago`);
  }
  return { date: value, catchUp: value !== today };
}

/**
 * Weekly newsletter (.github/workflows/weekly-newsletter.yml) — a broader
 * roundup of the past 7 days' real events plus a fuller look at our own
 * customers' aggregate scan stats. Separate from the daily blog above: same
 * underlying real-event sourcing (KEV/NVD/news), wider lookback window,
 * weekly framing, its own slug so the two never collide even when published
 * on the same day.
 */
export async function generateWeeklyNewsletterPost(supabaseAdmin: SupabaseClient): Promise<NewsletterPost> {
  const [stats, kevEntries, rankedCves, allNews] = await Promise.all([
    collectRecentScanStats(supabaseAdmin),
    fetchRecentKevEntries(7),
    fetchRecentHighSeverityCves(7),
    fetchRecentSecurityNews(7, 15),
  ]);
  const news = allNews.filter((a) => !isDigest(a.title)).slice(0, 12);
  const nvdCves = relevantCves(await attachCitedCves(rankedCves, news), news);
  const kevMatches = correlateKevWithFingerprint(kevEntries);
  const stories = storiesFor(news, kevMatches);

  const weekLabel = new Date().toISOString().slice(0, 10);
  const slug = `week-of-${weekLabel}`;

  const { text: body, aiWritten } = await draftBody(stats, kevMatches, nvdCves, news, stories, "weekly");
  const title = briefTitle(stories, { date: weekLabel, weekly: true });
  const excerpt = leadParagraph(stories) || `The week's security stories, and what ${stats.totalScans} of our own scans found.`;

  return { slug, title, excerpt, body, aiWritten };
}

async function draftBody(
  stats: AggregateStats,
  kevMatches: KevMatch[],
  nvdCves: NvdCve[],
  news: NewsArticle[],
  stories: Story[],
  cadence: "daily" | "weekly",
  catchUpDate?: string
): Promise<{ text: string; aiWritten: boolean }> {
  const fallback = { text: buildDeterministicPost(stats, kevMatches, nvdCves, news, stories, cadence, catchUpDate), aiWritten: false };

  const endpoint = process.env.AZURE_OPENAI_ENDPOINT;
  const apiKey = process.env.AZURE_OPENAI_KEY;
  const deployment = process.env.AZURE_OPENAI_DEPLOYMENT;
  if (!endpoint || !apiKey || !deployment) return fallback;

  const lookbackLabel = cadence === "daily" ? "the last couple of days" : "the past week";

  const newsContext =
    news.length > 0
      ? `\n\nReal security news from ${lookbackLabel} (source, title, summary — cite the source by name for anything you use, never invent an article that isn't in this list):\n` +
        news.map((a) => `- [${a.source}] "${a.title}" — ${a.summary || "(no summary available)"} (${a.link})`).join("\n")
      : "";

  const nvdContext =
    nvdCves.length > 0
      ? `\n\nRecent high/critical-severity CVEs newly published on NVD (${cadence === "daily" ? "last 24h" : "past 7 days"}):\n` +
        nvdCves
          .map((c) => `- ${c.cveId} (CVSS ${c.cvssScore}, ${c.severity}) — ${c.description || "no description available"}`)
          .join("\n")
      : "";

  const kevContext =
    kevMatches.length > 0
      ? `\n\nRecent entries from CISA's Known Exploited Vulnerabilities (KEV) catalog (added in the last 7 days):\n` +
        kevMatches
          .map(({ entry, matchedTech }) =>
            `- ${entry.cveId} — "${entry.vulnerabilityName}" affecting ${entry.vendorProject} ${entry.product}. ` +
            `Added to KEV on ${entry.dateAdded}${entry.dueDate ? ` (CISA remediation due date: ${entry.dueDate})` : ""}. ` +
            `Description: ${entry.shortDescription || "n/a"}. ` +
            (matchedTech
              ? `We DO detect ${matchedTech} in our scans, so this is a fair "check your version" mention.`
              : `We do NOT detect this product — mention only for general awareness, never imply we check for it.`)
          )
          .join("\n")
      : "";

  try {
    const res = await fetch(
      `${endpoint}/openai/deployments/${deployment}/chat/completions?api-version=2024-02-15-preview`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "api-key": apiKey },
        signal: AbortSignal.timeout(25000),
        body: JSON.stringify({
          messages: [
            {
              role: "system",
              content:
                `You are an experienced cyber security blogger writing a ${cadence === "daily" ? "daily brief" : "weekly roundup"} for ` +
                "small business owners in Scotland, published by Hebrides Cyber. Write like a knowledgeable " +
                "security journalist, not a corporate newsletter — direct, specific, a little conversational, " +
                `but always accurate. Plain English, minimal jargon (explain any term a non-technical reader ` +
                `wouldn't know), ${cadence === "daily" ? "4-7" : "6-9"} short paragraphs in Markdown with a ` +
                "couple of headings.\n\n" +
                "HARD RULE: only report events, CVEs, and article titles/facts that appear in the data you are " +
                "given below. Never invent an incident, a company name, a date, or a detail that isn't in the " +
                "provided sources — this is real news journalism, not creative writing. When you reference a " +
                "news article, name the outlet it came from. When you reference a CVE, cite its ID. If nothing " +
                "provided is genuinely newsworthy or relevant to a small business audience, say so plainly and " +
                "write about the scan stats instead — do not pad with a forced or exaggerated framing of a minor " +
                "item.\n\n" +
                "Open with what happened, in your own words: never copy a headline, never open by describing the " +
                "post itself. Follow with a short '## What to do' list saying who each step is for. Write dates like " +
                "21 December 2026.\n\n" +
                "For the KEV entries specifically: only claim 'we detect this' when the entry explicitly says so.",
            },
            {
              role: "user",
              content:
                (catchUpDate
                  ? `This is a catch-up brief for ${catchUpDate}, written later because the scheduled run was missed. ` +
                    `Write it as the brief for ${catchUpDate}: never call anything "today", and never say there was no news, ` +
                    "because news from then may be missing from the list.\n\n"
                  : "") +
                `Sources for ${cadence === "daily" ? "today's brief" : "this week's roundup"}:` +
                newsContext +
                nvdContext +
                kevContext +
                `\n\nOur own product's scan stats from the past 7 days (${cadence === "daily" ? "use as a short closing section, not the main content" : "a fuller section is appropriate here since this is the weekly roundup"}):\n` +
                `- Sites scanned: ${stats.totalScans}\n` +
                `- Findings by severity: ${JSON.stringify(stats.findingsBySeverity)}\n` +
                `- Most common issues: ${stats.topFindingTitles.map((t) => `${t.title} (${t.count}x)`).join(", ") || "none"}` +
                `\n\nWrite ${cadence === "daily" ? "today's cyber security brief" : "this week's cyber security roundup"} in Markdown, leading with the real news/CVE content above.`,
            },
          ],
          max_tokens: 900,
          temperature: 0.6,
        }),
      }
    );
    if (!res.ok) return fallback;
    const json = (await res.json()) as { choices?: Array<{ message?: { content?: string } }> };
    const text = json.choices?.[0]?.message?.content?.trim();
    return text ? { text, aiWritten: true } : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Deterministic template for the KEV section. Only ever includes entries
 * that correlate with something fingerprint.ts actually detects — an entry
 * with no matched technology is general threat intel we can't honestly tie
 * to product coverage, so a fully deterministic (non-AI) template omits it
 * rather than risk an overclaim. Returns "" (section omitted entirely) when
 * there's nothing relevant this week — never padded with irrelevant CVEs.
 */
export function buildKevSection(kevMatches: KevMatch[]): string {
  const relevant = kevMatches.filter((m) => m.matchedTech !== null).slice(0, 2);
  if (relevant.length === 0) return "";

  // Every interpolated field below is real external text (CISA's KEV
  // catalog) Hebrides Cyber doesn't control — HTML-escaped before it ever
  // becomes part of the markdown body, so a vulnerability name/product
  // string that happens to contain a literal <script>/<img onerror=...>
  // (not unheard of when a KEV entry describes an XSS itself) can't survive
  // as markup once marked.parse() converts this to HTML. Belt-and-braces
  // with the DOMPurify sanitization at render time (src/app/blog/[slug]/page.tsx) —
  // this is the fix at the point untrusted text enters the document, that
  // one is the fix at the point it's rendered.
  const lines = relevant.map(({ entry, matchedTech }) => {
    const due = entry.dueDate
      ? ` CISA's federal remediation deadline for this one is ${escapeHtml(entry.dueDate)}.`
      : "";
    return (
      `- **${escapeHtml(entry.vulnerabilityName)}** (${escapeHtml(entry.cveId)}, affecting ${escapeHtml(entry.vendorProject)} ` +
      `${escapeHtml(entry.product)}) was added to CISA's Known Exploited Vulnerabilities catalog on ` +
      `${escapeHtml(entry.dateAdded)} — confirmed under active exploitation in the wild.${due} We detect ` +
      `**${escapeHtml(matchedTech ?? "")}** on scanned sites, so if you're running it, it's worth checking your ` +
      `version is current.`
    );
  });

  return `

## Known exploited vulnerabilities to know about

${lines.join("\n")}

*Per [CISA's Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).*`;
}

export function buildNvdSection(cves: NvdCve[]): string {
  if (cves.length === 0) return "";
  // c.description is NVD's own free-text field — routinely contains a
  // literal <script>/onerror snippet when the CVE it's describing IS an
  // XSS. Escaped for the same reason as buildKevSection above.
  const lines = cves.slice(0, 4).map((c) => {
    const rawDesc = c.description
      ? tidyExcerpt(c.description, 220)
      : "No description available yet.";
    return `- **${escapeHtml(c.cveId)}** (CVSS ${c.cvssScore}, ${escapeHtml(c.severity ?? "unrated")}) — ${escapeHtml(rawDesc)}`;
  });
  return `

## Newly published, high-severity CVEs

${lines.join("\n")}

*Source: [NIST National Vulnerability Database](https://nvd.nist.gov/).*`;
}

/** Stories a post lists, which are also the ones its title and opening may name. */
const NEWS_LISTED = 5;

export function buildNewsSection(news: NewsArticle[]): string {
  if (news.length === 0) return "";
  // a.title/a.summary/a.source are third-party RSS feed text (see
  // parseRssItems above) — a.summary is already HTML-tag-stripped at parse
  // time, but a.title isn't, so escape all three here for the same reason
  // as buildKevSection/buildNvdSection.
  const lines = news.slice(0, NEWS_LISTED).map((a) => {
    const summary = a.summary ? ` — ${escapeHtml(tidyExcerpt(a.summary, 200))}` : "";
    return `- **[${escapeHtml(a.title)}](${a.link})** (${escapeHtml(a.source)})${summary}`;
  });
  return `

## In the news

${lines.join("\n")}`;
}

function buildDeterministicPost(
  stats: AggregateStats,
  kevMatches: KevMatch[],
  nvdCves: NvdCve[],
  news: NewsArticle[],
  stories: Story[],
  cadence: "daily" | "weekly",
  catchUpDate?: string
): string {
  const hasRealEventContent = kevMatches.length > 0 || nvdCves.length > 0 || news.length > 0;
  const lookbackLabel = cadence === "daily" ? "the last couple of days" : "the past week";

  const counts = ["critical", "high", "medium", "low", "info"]
    .filter((sev) => stats.findingsBySeverity[sev] > 0)
    .map((sev) => `${stats.findingsBySeverity[sev]} ${sev === "info" ? "for information only" : sev}`);
  const findings = counts.length > 1 ? `${counts.slice(0, -1).join(", ")} and ${counts[counts.length - 1]}` : counts[0];

  const topLines = stats.topFindingTitles.map((t) => `1. ${t.title} (seen ${t.count}x)`).join("\n");

  const opening = hasRealEventContent
    ? leadParagraph(stories) || `Here are the security stories and new software flaws from ${lookbackLabel}.`
    : catchUpDate
      ? `We found no newly exploited or high-severity vulnerabilities around ${catchUpDate} — a good moment to check your own site's basics instead.`
      : `Nothing major broke in the news over ${lookbackLabel} — a good moment to check your own site's basics instead.`;

  const statsHeading = cadence === "daily" ? "How our own customers' sites are doing" : "This week in our own scan data";

  const advice = whatToDo(stories);

  return `${opening}
${advice ? `\n${advice}\n` : ""}${buildNewsSection(news)}
${buildNvdSection(nvdCves)}
${buildKevSection(kevMatches)}

## ${statsHeading}

We ran **${stats.totalScans}** Security Score scans across our customers in the past 7 days. ${findings ? `Findings by severity: ${findings}.` : "They recorded no findings."}

${topLines ? `Most common issues:\n\n${topLines}` : "Nothing stood out — most sites checked out clean."}

Want to know where your own site stands? [Run a free Security Score scan](/dashboard).

*This ${cadence === "daily" ? "brief is generated daily" : "roundup is generated weekly"} from CISA's KEV
catalog, NIST's NVD, a small set of established security news feeds, and
Hebrides Cyber's own (anonymised) scan data.*`;
}
