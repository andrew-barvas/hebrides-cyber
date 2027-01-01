// Threat Watch early intake: the pure half (docs/THREAT-WATCH.md §20).
//
// Parses three vendor feeds into draft candidates, and decides which ones are
// worth a curator's time:
//   - Microsoft's Security Update Guide (MSRC CVRF v3.0 monthly documents);
//   - Oracle's security advisories (the security-alerts RSS, then each
//     advisory's CSAF 2.0 file);
//   - NCSC alerts (the NCSC news RSS).
//
// Everything read from a feed is untrusted data. Only checked values leave
// this file: CVE ids matched against CVE_ID_RE, numbers, dates, short titles
// and product names reduced to plain text, KB numbers, builds, CWE ids and
// CVSS vectors matched against their own patterns, and links we build ourselves or
// accept only on the vendor's own host. Vendor descriptions and FAQ text are
// never kept (MSRC's FAQ explains how an attacker could exploit the flaw).
// Nothing here fetches, writes or evaluates anything.
import { XMLParser } from "fast-xml-parser";
import { FEED_LABELS, NO_FACTS, isNetwork, isRemoteUnauthenticated, type AdvisoryFacts, type AdvisoryFeed, type AdvisoryFix, type AdvisorySignal, type Exploitability } from "./advisoryFacts";
import { CVE_ID_RE, SLUG_RE, isExploitLink, type ThreatSeverity } from "./catalogue";

export { ADVISORY_FEEDS, FEED_LABELS, isRemoteUnauthenticated, vectorMetric, type AdvisoryFeed, type AdvisorySignal } from "./advisoryFacts";

// ---- The tunable rules (§20.3) ---------------------------------------------------

/** How far back a vendor revision or publication still counts. Covers days without a run. */
export const ADVISORY_WINDOW_DAYS = 14;
/** New drafts per feed per run, most important first; the rest wait for the next run. */
export const MAX_NEW_DRAFTS_PER_FEED = 25;
/** "Critical": CVSS 3.x base score at or above this, over the network, without privileges or user interaction. */
export const CRITICAL_SCORE = 9.0;
/** "High": at or above this, drafted only with a vendor exploitation signal. */
export const HIGH_SCORE = 7.0;
/** Oracle patch updates carry no exploitation status: only the very top scores are drafted. */
export const ORACLE_PATCH_UPDATE_MIN_SCORE = 10.0;
/** Oracle's out-of-band Security Alerts are urgent by definition: any high score is drafted. */
export const ORACLE_ALERT_MIN_SCORE = 7.0;

/** Caps on the details kept per advisory (§20.10). One IIS CVE listed 31 products. */
export const MAX_AFFECTED = 80;
export const MAX_FIXES = 40;
export const MAX_FIX_PRODUCTS = 20;

export type AdvisoryCandidate = {
  feed: AdvisoryFeed;
  /** The dedupe key: the CVE id, or the slug of an NCSC alert that names no CVE. */
  key: string;
  cveId: string | null;
  /** The maker, when the feed covers many. */
  vendor?: string;
  title: string;
  product: string | null;
  score: number | null;
  exploited: boolean;
  signal: AdvisorySignal;
  severity: ThreatSeverity;
  /** The vendor's first publication date (YYYY-MM-DD), when known. */
  disclosedAt: string | null;
  source: { url: string; title: string };
  /** The checked details stored for the curator (§20.10). */
  facts: AdvisoryFacts;
};

// ---- Plain text, dates and vectors ------------------------------------------------

const ENTITIES: Record<string, string> = { "&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&#39;": "'", "&apos;": "'", "&nbsp;": " " };

/** Feed text as one line of plain text: markup, entities and control characters gone, length capped. */
export function plainText(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  const text = value
    .replace(/<[^>]*>/g, " ")
    .replace(/&(?:amp|lt|gt|quot|#39|apos|nbsp);/g, (e) => ENTITIES[e] ?? " ")
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text;
}

/** Feed text safe for a GitHub Actions log line: no newline, no "::" workflow command. */
export function logSafe(value: string, max = 160): string {
  return plainText(value, max).replace(/:{2,}/g, ":");
}

/** Every CVE id named in the text, upper-cased, each once. */
export function cveIdsIn(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/CVE-\d{4}-\d{4,}/gi)) {
    const id = m[0].toUpperCase();
    if (CVE_ID_RE.test(id)) out.add(id);
  }
  return [...out].slice(0, 20);
}

/** A feed date as a Date, or null. A date-time with no zone (MSRC's) is read as UTC. */
export function parseFeedDate(value: unknown): Date | null {
  if (typeof value !== "string" || value.length > 64) return null;
  const v = value.trim();
  const d = new Date(/^\d{4}-\d{2}-\d{2}T[\d:.]+$/.test(v) ? `${v}Z` : v);
  return Number.isNaN(d.getTime()) ? null : d;
}

export const day = (d: Date) => d.toISOString().slice(0, 10);
export const windowStart = (now: Date, days = ADVISORY_WINDOW_DAYS) => new Date(now.getTime() - days * 86_400_000);
/** In the window: since its start, and not later than a day after now (a clock skew, never a future date). */
const inWindow = (d: Date | null, start: Date, now: Date): d is Date => d !== null && d >= start && d.getTime() <= now.getTime() + 86_400_000;

export function severityFor(score: number | null, alsoCritical = false): ThreatSeverity {
  return alsoCritical || (score !== null && score >= CRITICAL_SCORE) ? "critical" : "high";
}

export const asArray = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]);
export const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Each distinct name once, as short plain text. */
export function names(values: unknown[]): string[] {
  return [...new Set(values.map((v) => plainText(v, 120)).filter(Boolean))];
}

export const CWE_RE = /^CWE-\d{1,5}$/;
const VECTOR_RE = /^(?:CVSS:[34]\.\d\/)?[A-Za-z]{1,3}:[A-Za-z]{1,2}(?:\/[A-Za-z]{1,3}:[A-Za-z]{1,6})*$/;
/** A vector only when it is nothing but metrics: it is stored and shown. */
export const cleanVector = (v: string | null) => (v && v.length <= 200 && VECTOR_RE.test(v) ? v : null);

/** True when the link is https:// on exactly this host, under the path, and not an exploit link. */
export function onVendorHost(url: string, host: string, path: RegExp): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  return parsed.protocol === "https:" && parsed.hostname === host && !parsed.username && !parsed.password && path.test(parsed.pathname) && !isExploitLink(url);
}

// ---- RSS ---------------------------------------------------------------------------

export type RssItem = { title: string; link: string; description: string; pubDate: string };

/**
 * The items of an RSS 2.0 document, or null when it isn't one. A document that
 * declares a DOCTYPE or an entity is refused before parsing.
 */
export function parseRssItems(xml: string): RssItem[] | null {
  if (typeof xml !== "string" || /<!DOCTYPE|<!ENTITY/i.test(xml)) return null;
  let doc: unknown;
  try {
    doc = new XMLParser({ ignoreAttributes: true, parseTagValue: false, processEntities: true, htmlEntities: false }).parse(xml);
  } catch {
    return null;
  }
  const channel = isObject(doc) && isObject(doc.rss) ? doc.rss.channel : undefined;
  if (!isObject(channel)) return null;
  const text = (v: unknown) => (typeof v === "string" ? v.trim() : "");
  return asArray(channel.item)
    .filter(isObject)
    .map((item) => ({ title: text(item.title), link: text(item.link), description: text(item.description), pubDate: text(item.pubDate) }));
}

/** A vendor's news feed always holds something dated. One that doesn't has changed its format, which isn't "nothing new". */
const datedItems = (xml: string): RssItem[] | null => {
  const items = parseRssItems(xml);
  return items?.some((i) => parseFeedDate(i.pubDate)) ? items : null;
};

// ---- Microsoft (MSRC CVRF v3.0) ---------------------------------------------------------

export const MSRC_UPDATES_URL = "https://api.msrc.microsoft.com/cvrf/v3.0/updates";
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MSRC_ID_RE = /^\d{4}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$/;

export const msrcDocumentUrl = (id: string) => `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${id}`;
export const msrcCveUrl = (cveId: string) => `https://msrc.microsoft.com/update-guide/vulnerability/${cveId}`;

/** "2026-Dec" → "December 2026", for messages. */
export function msrcMonthLabel(id: string): string {
  const [y, m] = id.split("-");
  const full = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  const i = MONTHS.indexOf(m ?? "");
  return i >= 0 ? `${full[i]} ${y}` : id;
}

/**
 * The monthly documents to read: the months the window touches that MSRC has
 * published and revised since the window opened. A month that isn't listed
 * yet (before its first release) is simply not read. Null when the list isn't
 * one we recognise.
 */
export function msrcDocumentIds(updates: unknown, now: Date, days = ADVISORY_WINDOW_DAYS): string[] | null {
  if (!isObject(updates) || !Array.isArray(updates.value)) return null;
  const start = windowStart(now, days);
  const wanted = new Set<string>();
  for (let d = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), 1)); d <= now; d = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1))) {
    wanted.add(`${d.getUTCFullYear()}-${MONTHS[d.getUTCMonth()]}`);
  }
  const ids: string[] = [];
  let months = 0;
  for (const entry of updates.value) {
    if (!isObject(entry) || typeof entry.ID !== "string" || !MSRC_ID_RE.test(entry.ID) || !parseFeedDate(entry.CurrentReleaseDate)) continue;
    months++;
    if (!wanted.has(entry.ID)) continue;
    const revised = parseFeedDate(entry.CurrentReleaseDate);
    if (revised && revised >= start) ids.push(entry.ID);
  }
  // It lists every month since 2016, so none we can read means the format changed.
  return months > 0 ? ids.sort() : null;
}

export type MsrcFacts = {
  customerActionRequired: string | null;
  cna: string | null;
  exploited: boolean;
  moreLikely: boolean;
  score: number | null;
  vector: string | null;
  microsoftCritical: boolean;
};

/** §20.3's Microsoft rule: why this CVE is worth a draft, or null when it isn't. */
export function msrcSignal(f: MsrcFacts): AdvisorySignal | null {
  if (f.customerActionRequired?.toLowerCase() === "no") return null; // a cloud service Microsoft fixed itself
  if (f.exploited) return "exploited";
  if (f.cna !== "Microsoft") return null; // a third-party CVE MSRC republishes for Azure Linux or Edge
  if (f.score !== null && f.score >= CRITICAL_SCORE && isRemoteUnauthenticated(f.vector)) return "critical";
  if (f.score !== null && f.score >= HIGH_SCORE && f.moreLikely && isNetwork(f.vector)) return "likely";
  return null;
}

const EXPLOITABILITY_TEXT: Record<string, Exploitability> = {
  "exploitation detected": "detected",
  "exploitation more likely": "more_likely",
  "exploitation less likely": "less_likely",
  "exploitation unlikely": "unlikely",
};
const EXPLOITABILITY_ORDER: Exploitability[] = ["detected", "more_likely", "less_likely", "unlikely"];

/** Reads "Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation Detected". The most serious rating wins. */
function exploitStatus(values: string[]): { exploited: boolean; moreLikely: boolean; publiclyDisclosed: boolean | null; exploitability: Exploitability | null } {
  let exploited = false;
  let moreLikely = false;
  let publiclyDisclosed: boolean | null = null;
  const ratings = new Set<Exploitability>();
  for (const value of values) {
    for (const part of value.split(";")) {
      const [k, v] = part.split(":").map((s) => s.trim().toLowerCase());
      if (k === "exploited" && v === "yes") exploited = true;
      if (v === "exploitation detected") exploited = true;
      if (v === "exploitation more likely") moreLikely = true;
      if (k === "publicly disclosed" && (v === "yes" || v === "no")) publiclyDisclosed = publiclyDisclosed === true || v === "yes";
      if (v && EXPLOITABILITY_TEXT[v]) ratings.add(EXPLOITABILITY_TEXT[v]);
    }
  }
  return { exploited, moreLikely, publiclyDisclosed, exploitability: EXPLOITABILITY_ORDER.find((r) => ratings.has(r)) ?? null };
}

/** MSRC's product names by id. */
function msrcProducts(doc: Record<string, unknown>): Map<string, string> {
  const out = new Map<string, string>();
  const tree = isObject(doc.ProductTree) ? doc.ProductTree : {};
  for (const p of asArray(tree.FullProductName)) {
    if (!isObject(p) || typeof p.ProductID !== "string") continue;
    const name = plainText(p.Value, 120);
    if (name) out.set(p.ProductID, name);
  }
  return out;
}

/** The updates MSRC lists (remediation type 2), each KB and fixed build once. Its links and free text are left out. */
function msrcFixes(remediations: unknown, products: Map<string, string>): AdvisoryFix[] {
  const byUpdate = new Map<string, AdvisoryFix>();
  for (const r of asArray(remediations)) {
    if (!isObject(r) || r.Type !== 2) continue;
    const description = isObject(r.Description) && typeof r.Description.Value === "string" ? r.Description.Value.trim() : "";
    const kb = /^\d{6,8}$/.test(description) ? description : null;
    const build = typeof r.FixedBuild === "string" && /^\d[\w.-]{0,39}$/.test(r.FixedBuild.trim()) ? r.FixedBuild.trim() : null;
    if (!kb && !build) continue;
    const said = isObject(r.RestartRequired) && typeof r.RestartRequired.Value === "string" ? r.RestartRequired.Value.trim().toLowerCase() : "";
    const restart = said === "yes" || said === "no" || said === "maybe" ? said : null;
    const key = `${kb ?? ""}|${build ?? ""}`;
    const fix = byUpdate.get(key) ?? { kb, build, restart, products: [] };
    fix.restart ??= restart;
    fix.products = names([...fix.products, ...asArray(r.ProductID).map((id) => products.get(String(id)))]).slice(0, MAX_FIX_PRODUCTS);
    byUpdate.set(key, fix);
  }
  return [...byUpdate.values()].slice(0, MAX_FIXES);
}

/** The candidates in one MSRC monthly document, or a problem when it isn't one. */
export function parseMsrcDocument(doc: unknown, now: Date, days = ADVISORY_WINDOW_DAYS): { candidates: AdvisoryCandidate[]; problem: string | null } {
  if (!isObject(doc) || !Array.isArray(doc.Vulnerability)) return { candidates: [], problem: "not a CVRF document (no Vulnerability list)" };
  const start = windowStart(now, days);
  const products = msrcProducts(doc);
  const candidates: AdvisoryCandidate[] = [];
  let understood = 0;
  for (const v of doc.Vulnerability) {
    if (!isObject(v) || typeof v.CVE !== "string") continue;
    const cveId = v.CVE.trim().toUpperCase();
    if (!CVE_ID_RE.test(cveId)) continue;
    const revisions = asArray(v.RevisionHistory)
      .map((r) => (isObject(r) ? parseFeedDate(r.Date) : null))
      .filter((d): d is Date => d !== null && d.getUTCFullYear() > 1);
    if (revisions.length === 0) continue;
    understood++;
    const latest = new Date(Math.max(...revisions.map((d) => d.getTime())));
    if (!inWindow(latest, start, now)) continue;
    const first = new Date(Math.min(...revisions.map((d) => d.getTime())));

    const notes = asArray(v.Notes).filter(isObject);
    const note = (type: number) => {
      const n = notes.find((x) => x.Type === type);
      return n && typeof n.Value === "string" ? n.Value.trim() : null;
    };
    const threats = asArray(v.Threats).filter(isObject);
    const threatText = (type: number) =>
      threats.filter((t) => t.Type === type).map((t) => (isObject(t.Description) && typeof t.Description.Value === "string" ? t.Description.Value : ""));
    const sets = asArray(v.CVSSScoreSets)
      .filter(isObject)
      .map((s) => ({ score: typeof s.BaseScore === "number" && s.BaseScore >= 0 && s.BaseScore <= 10 ? s.BaseScore : null, vector: typeof s.Vector === "string" ? s.Vector.slice(0, 200) : null }))
      .filter((s) => s.score !== null)
      .sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
    const status = exploitStatus(threatText(1));
    const microsoftCritical = threatText(3).some((s) => s.trim().toLowerCase() === "critical");
    const facts: MsrcFacts = {
      customerActionRequired: note(6),
      cna: note(8),
      exploited: status.exploited,
      moreLikely: status.moreLikely,
      score: sets[0]?.score ?? null,
      vector: sets[0]?.vector ?? null,
      microsoftCritical,
    };
    const signal = msrcSignal(facts);
    if (!signal) continue;
    const affected = names(
      asArray(v.ProductStatuses)
        .filter(isObject)
        .filter((s) => s.Type === 3) // known affected
        .flatMap((s) => asArray(s.ProductID))
        .map((id) => products.get(String(id)))
    );
    candidates.push({
      feed: "msrc",
      key: cveId,
      cveId,
      title: plainText(isObject(v.Title) ? v.Title.Value : "", 120) || cveId,
      product: plainText(note(7), 80) || null,
      score: facts.score,
      exploited: facts.exploited,
      signal,
      severity: severityFor(facts.score, facts.exploited && microsoftCritical),
      disclosedAt: day(first),
      source: { url: msrcCveUrl(cveId), title: `Microsoft Security Update Guide: ${cveId}` },
      facts: {
        vector: cleanVector(facts.vector),
        publiclyDisclosed: status.publiclyDisclosed,
        exploitability: status.exploitability,
        cwes: names(asArray(v.CWE).map((c) => (isObject(c) ? c.ID : null))).filter((c) => CWE_RE.test(c)).slice(0, 10),
        affected: affected.slice(0, MAX_AFFECTED),
        affectedTotal: affected.length,
        fixes: msrcFixes(v.Remediations, products),
        revisedAt: latest.toISOString(),
      },
    });
  }
  return { candidates, problem: doc.Vulnerability.length > 0 && understood === 0 ? "in a format we don't recognise" : null };
}

// ---- Oracle (security-alerts RSS + CSAF 2.0) ---------------------------------------------

export const ORACLE_RSS_URL = "https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml";
const ORACLE_ADVISORY_PATH = /^\/security-alerts\/[a-z0-9-]+\.html$/;
const ORACLE_CSAF_RE = /^https:\/\/www\.oracle\.com\/docs\/tech\/security-alerts\/[a-z0-9-]+csaf\.json$/;

export type OracleAdvisory = { title: string; url: string; publishedAt: string; kind: "alert" | "patch_update" };

/** The Oracle advisories published in the window, newest first. Null when the RSS can't be read. */
export function parseOracleRss(xml: string, now: Date, days = ADVISORY_WINDOW_DAYS): { advisories: OracleAdvisory[]; skipped: string[] } | null {
  const items = datedItems(xml);
  if (!items) return null;
  const start = windowStart(now, days);
  const advisories: OracleAdvisory[] = [];
  const skipped: string[] = [];
  for (const item of items) {
    const published = parseFeedDate(item.pubDate);
    if (!inWindow(published, start, now)) continue;
    const title = plainText(item.title, 200);
    if (!onVendorHost(item.link, "www.oracle.com", ORACLE_ADVISORY_PATH)) {
      skipped.push(`Oracle: "${title}" links off Oracle's security-alerts pages, so it was not read`);
      continue;
    }
    advisories.push({ title, url: item.link, publishedAt: day(published), kind: /security alert/i.test(title) ? "alert" : "patch_update" });
  }
  return { advisories, skipped };
}

/** The CSAF file an Oracle advisory page links, or null. Only Oracle's own CSAF path is accepted. */
export function findOracleCsafLink(html: string): string | null {
  if (typeof html !== "string") return null;
  for (const m of html.matchAll(/href\s*=\s*["']([^"'\s>]{1,300})["']/gi)) {
    if (ORACLE_CSAF_RE.test(m[1]) && !isExploitLink(m[1])) return m[1];
  }
  return null;
}

/** "Vulnerability in the Oracle WebLogic Server product of Oracle Fusion Middleware (component: …)" → "Oracle WebLogic Server". */
export function oracleProduct(description: string): string | null {
  const m = /^(?:Vulnerability|Security-in-Depth issue) in (?:the )?(.{3,100}?)(?: product of | component of | \(component:|\.)/.exec(plainText(description, 400));
  return m ? plainText(m[1], 80) : null;
}

/** Product names by id, from anywhere in a CSAF product tree. */
function csafProducts(tree: unknown): Map<string, string> {
  const out = new Map<string, string>();
  const add = (p: unknown) => {
    if (isObject(p) && typeof p.product_id === "string") out.set(p.product_id, plainText(p.name, 120));
  };
  const walk = (branches: unknown, depth: number) => {
    if (depth > 12) return;
    for (const b of asArray(branches)) {
      if (!isObject(b)) continue;
      add(b.product);
      walk(b.branches, depth + 1);
    }
  };
  if (isObject(tree)) {
    asArray(tree.full_product_names).forEach(add);
    walk(tree.branches, 0);
  }
  return out;
}

/** The candidates in one Oracle CSAF file, or a problem when it isn't one. */
export function parseOracleCsaf(doc: unknown, advisory: OracleAdvisory): { candidates: AdvisoryCandidate[]; problem: string | null } {
  if (!isObject(doc) || !isObject(doc.document) || !Array.isArray(doc.vulnerabilities)) return { candidates: [], problem: "not a CSAF document" };
  const seen = new Set<string>();
  const products = csafProducts(doc.product_tree);
  const tracking = isObject(doc.document.tracking) ? doc.document.tracking : {};
  const revisedAt = parseFeedDate(tracking.current_release_date)?.toISOString() ?? null;
  const candidates: AdvisoryCandidate[] = [];
  for (const v of doc.vulnerabilities) {
    if (!isObject(v) || typeof v.cve !== "string") continue;
    const cveId = v.cve.trim().toUpperCase();
    if (!CVE_ID_RE.test(cveId) || seen.has(cveId)) continue;
    const scores = asArray(v.scores)
      .filter(isObject)
      .map((s) => (isObject(s.cvss_v3) ? s.cvss_v3 : isObject(s.cvss_v4) ? s.cvss_v4 : null))
      .filter(isObject)
      .map((c) => ({ score: typeof c.baseScore === "number" && c.baseScore >= 0 && c.baseScore <= 10 ? c.baseScore : null, vector: typeof c.vectorString === "string" ? c.vectorString.slice(0, 200) : null }))
      .filter((s) => s.score !== null)
      .sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
    const top = scores[0];
    if (!top || top.score === null) continue;
    let signal: AdvisorySignal | null = null;
    if (advisory.kind === "alert" && top.score >= ORACLE_ALERT_MIN_SCORE) signal = "vendor_alert";
    if (advisory.kind === "patch_update" && top.score >= ORACLE_PATCH_UPDATE_MIN_SCORE && isRemoteUnauthenticated(top.vector)) signal = "critical";
    if (!signal) continue;
    seen.add(cveId);
    const description = asArray(v.notes).find((n) => isObject(n) && n.category === "description");
    const product = isObject(description) && typeof description.text === "string" ? oracleProduct(description.text) : null;
    const affected = names(asArray(isObject(v.product_status) ? v.product_status.known_affected : null).map((id) => products.get(String(id))));
    candidates.push({
      feed: "oracle",
      key: cveId,
      cveId,
      title: product ? `${cveId} in ${product}` : `${cveId} (Oracle)`,
      product,
      score: top.score,
      exploited: false,
      signal,
      severity: severityFor(top.score),
      disclosedAt: advisory.publishedAt,
      source: { url: advisory.url, title: advisory.title },
      // Oracle's file carries no exploitation status, and its patches are named only behind a support login.
      facts: {
        ...NO_FACTS,
        vector: cleanVector(top.vector),
        cwes: names(asArray(v.cwe).map((c) => (isObject(c) ? c.id : null))).filter((c) => CWE_RE.test(c)).slice(0, 10),
        affected: affected.slice(0, MAX_AFFECTED),
        affectedTotal: affected.length,
        revisedAt,
      },
    });
  }
  return { candidates, problem: null };
}

// ---- NCSC (news RSS) --------------------------------------------------------------------

export const NCSC_NEWS_URL = "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml";
const ALERT_RE = /vulnerab|exploit|security issue|^alert:/i;

/** The slug for an NCSC alert without a CVE: "ncsc-" and the last part of its link. */
export function ncscSlug(url: string): string | null {
  let path: string;
  try {
    path = new URL(url).pathname;
  } catch {
    return null;
  }
  const last = path.split("/").filter(Boolean).pop() ?? "";
  const slug = `ncsc-${last.toLowerCase().replace(/[^a-z0-9-]+/g, "-")}`.slice(0, 80).replace(/-+$/, "");
  return SLUG_RE.test(slug) && slug.length > "ncsc-".length ? slug : null;
}

/** The candidates in the NCSC news feed, or null when it can't be read. */
export function parseNcscRss(xml: string, now: Date, days = ADVISORY_WINDOW_DAYS): { candidates: AdvisoryCandidate[]; skipped: string[] } | null {
  const items = datedItems(xml);
  if (!items) return null;
  const start = windowStart(now, days);
  const candidates: AdvisoryCandidate[] = [];
  const skipped: string[] = [];
  for (const item of items) {
    const published = parseFeedDate(item.pubDate);
    if (!inWindow(published, start, now)) continue;
    const title = plainText(item.title, 120);
    const summary = plainText(item.description, 600);
    if (!ALERT_RE.test(title) && !ALERT_RE.test(summary)) continue;
    if (!onVendorHost(item.link, "www.ncsc.gov.uk", /^\/[a-z0-9/-]+$/)) {
      skipped.push(`NCSC: "${title}" links off www.ncsc.gov.uk, so it was not drafted`);
      continue;
    }
    const text = `${title} ${summary}`;
    const base = {
      feed: "ncsc" as const,
      title: title || "NCSC alert",
      product: null,
      score: null,
      exploited: /actively exploited|active exploitation|being exploited|being actively/i.test(text),
      signal: "ncsc_alert" as const,
      severity: (/\bcritical\b/i.test(text) ? "critical" : "high") as ThreatSeverity,
      disclosedAt: day(published),
      source: { url: item.link, title: `NCSC: ${title}`.slice(0, 200) },
      facts: { ...NO_FACTS, revisedAt: published.toISOString() },
    };
    const cves = cveIdsIn(text);
    if (cves.length > 0) {
      for (const cveId of cves) candidates.push({ ...base, key: cveId, cveId });
      continue;
    }
    const slug = ncscSlug(item.link);
    if (slug) candidates.push({ ...base, key: slug, cveId: null });
  }
  return { candidates, skipped };
}

// ---- Ranking and the draft -----------------------------------------------------------------

/** Most important first: exploited, then by score (unscored last), then by key. */
export function rankCandidates(list: AdvisoryCandidate[]): AdvisoryCandidate[] {
  return [...list].sort((a, b) => Number(b.exploited) - Number(a.exploited) || (b.score ?? -1) - (a.score ?? -1) || a.key.localeCompare(b.key));
}

export const advisoryDraftSlug = (c: Pick<AdvisoryCandidate, "cveId" | "key">) => (c.cveId ? `adv-${c.cveId.toLowerCase()}` : c.key);

export type AdvisoryDraft = {
  threat: { slug: string; name: string; severity: ThreatSeverity; affected_text: string; disclosed_at: string | null; origin: "advisory_auto"; status: "draft" };
  cveId: string | null;
  source: { kind: "vendor" | "ncsc" | "nvd"; url: string; title: string; retrieved_at: string };
};

/** The draft a candidate becomes. Summary and fix are left for the curator to write. */
export function advisoryDraft(c: AdvisoryCandidate, today: string): AdvisoryDraft {
  return {
    threat: {
      slug: advisoryDraftSlug(c),
      name: plainText(c.title, 120) || c.key,
      severity: c.severity,
      affected_text: c.product ? `${c.product} (from the vendor advisory; check it for affected versions).` : "",
      disclosed_at: c.disclosedAt,
      origin: "advisory_auto",
      status: "draft",
    },
    cveId: c.cveId,
    source: { kind: c.feed === "ncsc" ? "ncsc" : c.source.url.startsWith("https://nvd.nist.gov/") ? "nvd" : "vendor", url: c.source.url, title: plainText(c.source.title, 200) || FEED_LABELS[c.feed], retrieved_at: today },
  };
}
