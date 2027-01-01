// Threat Watch early intake from vendor advisories (docs/THREAT-WATCH.md §20).
// Run by src/scripts/check-vendor-advisories.ts as its own step of
// emerging-threats.yml, when THREAT_WATCH_ENABLED is on.
//
// 1. Reads Microsoft's, Oracle's and NCSC's feeds, and the other makers'
//    records in NVD (nvdFeed.ts), each on its own. A feed
//    that can't be read is an error in the summary (the step exits 1), never
//    "nothing new" (rule 7). The other feeds carry on.
// 2. Drafts a threat (origin advisory_auto) for each qualifying CVE that isn't
//    in the catalogue yet: at most MAX_NEW_DRAFTS_PER_FEED a run, most
//    important first. Drafts never reach the board; a curator publishes.
// 3. A CVE already in an auto-draft gets this feed's source added instead,
//    so one CVE never becomes two drafts. A later KEV listing enriches the
//    same draft (seedKevDrafts in job.ts).
// 4. Stores what each advisory says (score, affected products, updates) in
//    threat_advisory_facts for the curator (§20.10). Every qualifying CVE is
//    stored on every run, so existing drafts are filled in and a vendor's
//    revision is picked up.
//
// Idempotent: the slug is unique and existing CVEs are skipped, so a re-run
// (or two overlapping runs) adds nothing twice.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { storeAdvisoryFacts } from "./advisoryFactsStore";
import {
  FEED_LABELS,
  MAX_NEW_DRAFTS_PER_FEED,
  MSRC_UPDATES_URL,
  NCSC_NEWS_URL,
  ORACLE_RSS_URL,
  advisoryDraft,
  findOracleCsafLink,
  msrcDocumentIds,
  msrcDocumentUrl,
  msrcMonthLabel,
  parseMsrcDocument,
  parseNcscRss,
  parseOracleCsaf,
  parseOracleRss,
  rankCandidates,
  type AdvisoryCandidate,
  type AdvisoryFeed,
} from "./advisoryFeeds";
import { readThreatSwitches } from "./config";
import { PLUGIN_VENDOR } from "./nvdNotice";
import { NVD_SOURCES_URL, NVD_VENDORS, nvdQueryUrl, parseNvdPage, unknownNvdVendors } from "./nvdFeed";

const SOURCE = "vendor-advisories";

// ---- Fetching ----------------------------------------------------------------------

export type FetchResult = { ok: true; body: string } | { ok: false; error: string };
export type FetchText = (url: string, opts: { accept?: string; headers?: Record<string, string>; maxBytes: number; timeoutMs: number }) => Promise<FetchResult>;

const MB = 1024 * 1024;
const LIMITS = {
  msrcList: { maxBytes: 4 * MB, timeoutMs: 30_000 },
  msrcDocument: { maxBytes: 64 * MB, timeoutMs: 120_000 },
  page: { maxBytes: 4 * MB, timeoutMs: 30_000 },
  csaf: { maxBytes: 16 * MB, timeoutMs: 60_000 },
  nvd: { maxBytes: 32 * MB, timeoutMs: 60_000 },
};

/** GET a URL as text with a timeout and a size cap. Never throws. */
export const httpFetchText: FetchText = async (url, { accept, headers, maxBytes, timeoutMs }) => {
  try {
    const res = await fetch(url, {
      headers: { "User-Agent": "HebridesCyber-ThreatWatch/1.0", ...(accept ? { Accept: accept } : {}), ...headers },
      redirect: "follow",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
    const declared = Number(res.headers.get("content-length") ?? "0");
    if (declared > maxBytes) return { ok: false, error: `larger than ${Math.round(maxBytes / MB)} MB` };
    const body = await res.text();
    if (body.length > maxBytes) return { ok: false, error: `larger than ${Math.round(maxBytes / MB)} MB` };
    return { ok: true, body };
  } catch (err) {
    const e = err as Error & { cause?: { code?: string } };
    return { ok: false, error: e.name === "TimeoutError" ? "timed out" : (e.cause?.code ?? e.message ?? "request failed").slice(0, 120) };
  }
};

const TRIES = 3;
const RETRY_PAUSE_MS = 5_000;
/** A missing page or one that is too big won't change in a few seconds; a timeout, a dropped connection, a busy or broken server might. */
const mayPass = (error: string) => !/^larger than |^HTTP 4(?!08|29)/.test(error);

/** The same download, tried three times before it counts as a failure, so one bad moment doesn't leave a feed unread until the next run. */
export function withRetries(fetchText: FetchText, pause: Pause = sleep): FetchText {
  return async (url, opts) => {
    for (let i = 1; ; i++) {
      const out = await fetchText(url, opts);
      if (out.ok || i === TRIES || !mayPass(out.error)) return out;
      await pause(RETRY_PAUSE_MS * i);
    }
  };
}

function parseJson(body: string): unknown {
  try {
    return JSON.parse(body) as unknown;
  } catch {
    return undefined;
  }
}

// ---- Reading the feeds -------------------------------------------------------------

export type FeedRead = { feed: AdvisoryFeed; candidates: AdvisoryCandidate[]; errors: string[]; notices: string[] };

export async function readMsrc(fetchText: FetchText, now: Date): Promise<FeedRead> {
  const out: FeedRead = { feed: "msrc", candidates: [], errors: [], notices: [] };
  const list = await fetchText(MSRC_UPDATES_URL, { accept: "application/json", ...LIMITS.msrcList });
  if (!list.ok) {
    out.errors.push(`Microsoft: could not read the update list: ${list.error}`);
    return out;
  }
  const ids = msrcDocumentIds(parseJson(list.body), now);
  if (!ids) {
    out.errors.push("Microsoft: the update list was not in the expected format");
    return out;
  }
  for (const id of ids) {
    const doc = await fetchText(msrcDocumentUrl(id), { accept: "application/json", ...LIMITS.msrcDocument });
    if (!doc.ok) {
      out.errors.push(`Microsoft: could not read ${msrcMonthLabel(id)}: ${doc.error}`);
      continue;
    }
    const parsed = parseMsrcDocument(parseJson(doc.body), now);
    if (parsed.problem) out.errors.push(`Microsoft: ${msrcMonthLabel(id)} is ${parsed.problem}`);
    out.candidates.push(...parsed.candidates);
  }
  return out;
}

export async function readOracle(fetchText: FetchText, now: Date): Promise<FeedRead> {
  const out: FeedRead = { feed: "oracle", candidates: [], errors: [], notices: [] };
  const rss = await fetchText(ORACLE_RSS_URL, { accept: "application/rss+xml, application/xml", ...LIMITS.page });
  if (!rss.ok) {
    out.errors.push(`Oracle: could not read the security-alerts feed: ${rss.error}`);
    return out;
  }
  const listed = parseOracleRss(rss.body, now);
  if (!listed) {
    out.errors.push("Oracle: the security-alerts feed was not in the expected format");
    return out;
  }
  out.notices.push(...listed.skipped);
  for (const advisory of listed.advisories) {
    const page = await fetchText(advisory.url, { accept: "text/html", ...LIMITS.page });
    if (!page.ok) {
      out.errors.push(`Oracle: could not read "${advisory.title}": ${page.error}`);
      continue;
    }
    const csafUrl = findOracleCsafLink(page.body);
    if (!csafUrl) {
      out.errors.push(`Oracle: "${advisory.title}" links no CSAF file`);
      continue;
    }
    const csaf = await fetchText(csafUrl, { accept: "application/json", ...LIMITS.csaf });
    if (!csaf.ok) {
      out.errors.push(`Oracle: could not read the CSAF file for "${advisory.title}": ${csaf.error}`);
      continue;
    }
    const parsed = parseOracleCsaf(parseJson(csaf.body), advisory);
    if (parsed.problem) out.errors.push(`Oracle: the CSAF file for "${advisory.title}" is ${parsed.problem}`);
    out.candidates.push(...parsed.candidates);
  }
  return out;
}

export async function readNcsc(fetchText: FetchText, now: Date): Promise<FeedRead> {
  const out: FeedRead = { feed: "ncsc", candidates: [], errors: [], notices: [] };
  const rss = await fetchText(NCSC_NEWS_URL, { accept: "application/rss+xml, application/xml", ...LIMITS.page });
  if (!rss.ok) {
    out.errors.push(`NCSC: could not read the news feed: ${rss.error}`);
    return out;
  }
  const parsed = parseNcscRss(rss.body, now);
  if (!parsed) {
    out.errors.push("NCSC: the news feed was not in the expected format");
    return out;
  }
  out.notices.push(...parsed.skipped);
  out.candidates.push(...parsed.candidates);
  return out;
}

/** NVD asks for six seconds between requests. */
export const NVD_PAUSE_MS = 6_000;
const NVD_MAX_PAGES = 5;
export type Pause = (ms: number) => Promise<void>;
const sleep: Pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** One request per maker, in turn. NVD is often busy, so each is tried three times before it counts as a failure. */
export async function readNvd(fetchText: FetchText, now: Date, opts: { apiKey?: string; pause?: Pause } = {}): Promise<FeedRead> {
  const out: FeedRead = { feed: "nvd", candidates: [], errors: [], notices: [] };
  const pause = opts.pause ?? sleep;
  const get = async (url: string): Promise<FetchResult> => {
    let last: FetchResult = { ok: false, error: "not tried" };
    for (let i = 1; i <= TRIES; i++) {
      last = await fetchText(url, { accept: "application/json", ...(opts.apiKey ? { headers: { apiKey: opts.apiKey } } : {}), ...LIMITS.nvd });
      await pause(NVD_PAUSE_MS * (last.ok ? 1 : i));
      if (last.ok) break;
    }
    return last;
  };

  const sources = await get(NVD_SOURCES_URL);
  if (!sources.ok) {
    // Every request goes to the same service, so the rest would only wait to fail too.
    out.errors.push(`NVD: could not read its list of sources: ${sources.error}`);
    return out;
  }
  const unknown = unknownNvdVendors(parseJson(sources.body));
  if (!unknown) out.errors.push("NVD: its list of sources was not in the expected format");
  for (const v of unknown ?? []) out.errors.push(`NVD: no longer lists ${v.name} as ${v.source}, so its advisories were not read`);

  for (const vendor of NVD_VENDORS) {
    if (unknown?.includes(vendor)) continue;
    let read = 0;
    for (let n = 0; n < NVD_MAX_PAGES; n++) {
      const res = await get(nvdQueryUrl(vendor, now, read));
      if (!res.ok) {
        out.errors.push(`NVD: could not read ${vendor.name}: ${res.error}`);
        break;
      }
      const page = parseNvdPage(parseJson(res.body), vendor, now);
      if (page.problem) {
        out.errors.push(`NVD: the answer for ${vendor.name} is ${page.problem}`);
        break;
      }
      out.candidates.push(...page.candidates);
      read += page.read;
      if (read >= page.total || page.read === 0) break;
      if (n === NVD_MAX_PAGES - 1) out.errors.push(`NVD: read only ${read} of ${page.total} records for ${vendor.name}`);
    }
  }
  return out;
}

// ---- Drafting ----------------------------------------------------------------------

export type AdvisorySummary = {
  /** Candidates that qualified, per feed, before dedupe. */
  candidates: Record<AdvisoryFeed, number>;
  /** New drafts, by key (CVE id or NCSC slug). */
  drafted: string[];
  /** Existing auto-drafts given this feed's source. */
  enriched: string[];
  /** Already in the catalogue (published, curated or retired, or the source was there). */
  known: number;
  /** On the automatic list but not drafted: another flaw in an advisory that has a draft, or a plugin flaw nobody is reported to be using. */
  listOnly: number;
  /** Over the per-feed cap this run: drafted on a later run. */
  deferred: Record<AdvisoryFeed, number>;
  notices: string[];
  errors: string[];
  skipped: string | null;
  migrationPending: boolean;
  /** CVE and feed pairs whose details were stored or refreshed. */
  factsStored: number;
  /** Migration 102 isn't applied: the drafts are made, without the details. */
  factsPending: boolean;
};

const perFeed = (): Record<AdvisoryFeed, number> => ({ msrc: 0, oracle: 0, nvd: 0, ncsc: 0 });
const emptySummary = (): AdvisorySummary => ({
  candidates: perFeed(),
  drafted: [],
  enriched: [],
  known: 0,
  listOnly: 0,
  deferred: perFeed(),
  notices: [],
  errors: [],
  skipped: null,
  migrationPending: false,
  factsStored: 0,
  factsPending: false,
});

type Existing = { threatId: string; origin: string; status: string };
const AUTO_ORIGINS = new Set(["kev_auto", "advisory_auto"]);

async function existingCves(supabase: SupabaseClient, ids: string[], summary: AdvisorySummary): Promise<Map<string, Existing> | null> {
  const found = new Map<string, Existing>();
  for (let i = 0; i < ids.length; i += 200) {
    const { data, error } = await supabase.from("threat_cves").select("threat_id, cve_id, threats(origin, status)").in("cve_id", ids.slice(i, i + 200));
    if (error) {
      if (isMissingSchemaError(error)) summary.migrationPending = true;
      else summary.errors.push(`could not read the catalogue's CVEs: ${error.message}`);
      return null;
    }
    type Row = { threat_id: string; cve_id: string; threats: { origin: string; status: string } | null };
    for (const r of (data ?? []) as unknown as Row[]) found.set(r.cve_id, { threatId: r.threat_id, origin: r.threats?.origin ?? "", status: r.threats?.status ?? "" });
  }
  return found;
}

/**
 * One maker's update can fix forty flaws at once. In NVD each is its own record,
 * so all but the exploited ones share a draft: the first, which links the advisory.
 */
const sharesDraft = (c: AdvisoryCandidate) => c.feed === "nvd" && !c.exploited && advisoryDraft(c, "").source.kind === "vendor";

/** The advisories among these that some threat links already. Null when that can't be read. */
async function knownAdvisories(supabase: SupabaseClient, candidates: AdvisoryCandidate[], summary: AdvisorySummary): Promise<Set<string> | null> {
  const urls = [...new Set(candidates.filter(sharesDraft).map((c) => c.source.url))];
  const found = new Set<string>();
  for (let i = 0; i < urls.length; i += 50) {
    const { data, error } = await supabase.from("threat_sources").select("url").in("url", urls.slice(i, i + 50));
    if (error) {
      summary.errors.push(`could not read which advisories have a draft: ${error.message}`);
      return null;
    }
    for (const r of (data ?? []) as Array<{ url: string }>) found.add(r.url);
  }
  return found;
}

/** Adds the candidate's source to an existing auto-draft, once. True when it was added. */
async function addSource(supabase: SupabaseClient, threatId: string, c: AdvisoryCandidate, today: string, summary: AdvisorySummary, dryRun: boolean): Promise<boolean> {
  const source = advisoryDraft(c, today).source;
  const { data, error } = await supabase.from("threat_sources").select("id").eq("threat_id", threatId).eq("url", source.url).limit(1);
  if (error) {
    summary.errors.push(`${c.key}: could not read its sources: ${error.message}`);
    return false;
  }
  if (((data ?? []) as unknown[]).length > 0) return false;
  if (!dryRun) {
    const { error: insertError } = await supabase.from("threat_sources").insert({ threat_id: threatId, ...source });
    if (insertError) {
      summary.errors.push(`${c.key}: could not add the ${FEED_LABELS[c.feed]} source: ${insertError.message}`);
      return false;
    }
  }
  return true;
}

const isCheckViolation = (error: { code?: string } | null) => error?.code === "23514";

export async function seedAdvisoryDrafts(supabase: SupabaseClient, candidates: AdvisoryCandidate[], now: Date, summary: AdvisorySummary, dryRun: boolean): Promise<void> {
  if (candidates.length === 0) return;
  const ranked = rankCandidates(candidates);
  const cveIds = [...new Set(ranked.map((c) => c.cveId).filter((id): id is string => Boolean(id)))];
  const existing = await existingCves(supabase, cveIds, summary);
  if (!existing) return;
  const advisories = await knownAdvisories(supabase, ranked, summary);
  if (!advisories) return;
  const today = now.toISOString().slice(0, 10);
  const draftedHere = new Map<string, string>(); // CVE id → threat id, for a second feed naming the same CVE
  const newPerFeed = perFeed();

  for (const c of ranked) {
    const known = c.cveId ? (existing.get(c.cveId) ?? (draftedHere.has(c.cveId) ? { threatId: draftedHere.get(c.cveId)!, origin: "advisory_auto", status: "draft" } : null)) : null;
    if (known) {
      if (known.status === "draft" && AUTO_ORIGINS.has(known.origin) && (await addSource(supabase, known.threatId, c, today, summary, dryRun))) {
        summary.enriched.push(`${c.key} (+${FEED_LABELS[c.feed]})`);
      } else {
        summary.known++;
      }
      continue;
    }
    if ((c.vendor === PLUGIN_VENDOR && !c.exploited) || (sharesDraft(c) && advisories.has(c.source.url))) {
      summary.listOnly++;
      continue;
    }
    if (newPerFeed[c.feed] >= MAX_NEW_DRAFTS_PER_FEED) {
      summary.deferred[c.feed]++;
      continue;
    }
    const d = advisoryDraft(c, today);
    advisories.add(c.source.url);
    if (dryRun) {
      newPerFeed[c.feed]++;
      summary.drafted.push(c.key);
      if (c.cveId) draftedHere.set(c.cveId, "dry-run");
      continue;
    }
    // ignoreDuplicates on the unique slug: an overlapping run's insert wins and this one adds nothing.
    const { data: inserted, error: insertError } = await supabase.from("threats").upsert(d.threat, { onConflict: "slug", ignoreDuplicates: true }).select("id");
    if (insertError) {
      if (isCheckViolation(insertError) || isMissingSchemaError(insertError)) {
        summary.migrationPending = true;
        return;
      }
      summary.errors.push(`${c.key}: could not draft: ${insertError.message}`);
      continue;
    }
    const id = ((inserted ?? []) as Array<{ id: string }>)[0]?.id;
    if (!id) {
      summary.known++; // the slug exists already (an NCSC alert drafted before, or a raced run)
      continue;
    }
    newPerFeed[c.feed]++;
    if (c.cveId) draftedHere.set(c.cveId, id);
    const writes = await Promise.all([
      c.cveId ? supabase.from("threat_cves").insert({ threat_id: id, cve_id: c.cveId }) : Promise.resolve({ error: null }),
      supabase.from("threat_sources").insert({ threat_id: id, ...d.source }),
    ]);
    const failed = writes.find((w) => w.error)?.error;
    if (failed) {
      summary.errors.push(`${c.key}: drafted but not complete: ${failed.message}`);
      continue;
    }
    summary.drafted.push(c.key);
    await logAuditEvent(supabase, {
      actorId: null,
      ownerId: null,
      action: "threat.drafted",
      resourceType: "threat",
      resourceId: id,
      metadata: { source: SOURCE, feed: c.feed, signal: c.signal, slug: d.threat.slug, cves: c.cveId ? [c.cveId] : [], score: c.score },
    });
  }
}

export async function runAdvisoryIntake(
  supabase: SupabaseClient,
  input: { fetchText?: FetchText; now?: Date; nvdApiKey?: string; pause?: Pause },
  opts: { dryRun?: boolean; log?: (line: string) => void } = {}
): Promise<AdvisorySummary> {
  const now = input.now ?? new Date();
  const fetchText = input.fetchText ?? httpFetchText;
  const dryRun = Boolean(opts.dryRun);
  const summary = emptySummary();

  const off = await readThreatSwitches(supabase);
  if (off === null) {
    summary.errors.push("could not read the Threat Watch kill switches: nothing done");
    return summary;
  }
  if (off.has("threat_watch.advisory_seed")) {
    summary.skipped = "the vendor-advisory switch is off in the admin Threats tab";
    opts.log?.(`Vendor advisories: skipped (${summary.skipped}).`);
    return summary;
  }

  const patient = withRetries(fetchText, input.pause);
  // readNvd has its own tries: NVD also wants a pause after each answer that worked.
  const reads = await Promise.all([readMsrc(patient, now), readOracle(patient, now), readNvd(fetchText, now, { apiKey: input.nvdApiKey, pause: input.pause }), readNcsc(patient, now)]);
  const candidates: AdvisoryCandidate[] = [];
  for (const read of reads) {
    summary.candidates[read.feed] = read.candidates.length;
    summary.errors.push(...read.errors);
    summary.notices.push(...read.notices);
    candidates.push(...read.candidates);
  }
  await seedAdvisoryDrafts(supabase, candidates, now, summary, dryRun);
  if (!dryRun) {
    const facts = await storeAdvisoryFacts(supabase, candidates, now);
    summary.factsStored = facts.stored;
    summary.factsPending = facts.migrationPending;
    if (facts.error) summary.errors.push(facts.error);
  }
  return summary;
}

