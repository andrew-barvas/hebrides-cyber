// Finding lifecycle — when each finding on each site was first seen, last
// seen and resolved (sql/migrations/043_finding_lifecycle_sla.sql), which is
// what remediation SLAs (slaMonitoring.ts) measure against. Synced after
// every completed scan by executeScan().
//
// The rule that matters: a scan can only resolve a finding it could have
// detected. On-demand scans are passive-only, so if one of them "didn't see"
// a nuclei or sqlmap finding from last night's full scan, that is not a fix —
// treating it as one would close the SLA clock, and the next full scan would
// reopen it with a fresh first_seen, understating how long it's been open.
// So each row records its `source` (the base suite, or the extended tool
// that produced it), and a scan resolves it only if that source ran to
// completion in the scan. The same rule bounds the history backfill.
//
// Identity is checkId, same as findingsDiff.ts; findings without one can't
// be tracked across scans and are skipped.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { isMissingSchemaError } from "./dbErrors";
import { leftOutOf } from "./checkGaps";
import { matchesLeftOut } from "./leftOutPaths";
import { readAllRows } from "./pagedRead";
import type { Finding } from "./scanners";
import { findingCheckIds } from "./findingConsolidation";
import { customTemplateOf, isExtendedToolFinding } from "./extendedToolCheckIds";
import { ACTIVE_TESTING_OFF_SINCE } from "./activeTesting";
import { EXTENDED_TOOL_NAMES, type ExtendedToolName } from "./scanProfiles";

/** A finding resolved this recently that shows up again is the same
 *  occurrence (a flapping check, a transient scanner error), not a new one:
 *  it reopens with its original first_seen_at. */
export const REOPEN_WINDOW_DAYS = 7;

/** How far back the first sync of a site looks to date its open findings. */
export const BACKFILL_SCAN_LIMIT = 45;

const DAY_MS = 24 * 60 * 60 * 1000;

export type ScanCoverage = {
  /** Tools held to their passive mode this scan because active testing is off (activeTesting.ts). */
  heldBackTools?: Set<string>;
  /** Any extended tool completed. */
  extendedRan: boolean;
  /** Normalised keys of the extended tools that completed. */
  completedTools: Set<string>;
  /** Normalised keys of base checks that errored or had no credential this
   *  scan. The base suite always runs, but a TLS timeout or a rate-limited
   *  WPScan lookup saw nothing, and must not resolve what it saw last time. */
  failedBaseChecks: Set<string>;
  /** checkId prefixes a completed extended tool reported it could not
   *  evaluate (its result's `incompleteChecks`): networkExposure completes
   *  even when the CVE index is unavailable, and its silence about
   *  network-exposure.service-cve:* findings then isn't a fix. Optional so
   *  coverage built elsewhere needn't carry it. */
  incompleteChecks?: Set<string>;
  /** checkIds a base check that otherwise ran couldn't evaluate this scan,
   *  from its `incompleteChecks` (recon.ts when Shodan InternetDB is down).
   *  Matches the id itself or any `id:key` beneath it. Optional: coverage
   *  built by hand (tests, older callers) has none. */
  incompleteBaseChecks?: Set<string>;
  /** Paths the crawl asked for and couldn't read: a `crawl.*` or `malware.*`
   *  finding about one of them stays open. */
  unreadPaths?: Set<string>;
  /** Pages the customer told us never to visit (leftOut.ts): a finding about one stays as it was. */
  leftOutPaths?: string[];
  /** When that list last grew. */
  leftOutSince?: string | null;
  /** Templates of the customer's own that ran, in custom checks that finished
   *  (customChecks.ts). Only these can vouch for a custom-nuclei:* finding: a
   *  deleted, disabled or refused template looked at nothing. Absent means none. */
  customTemplatesRun?: Set<string>;
};

export function normaliseToolKey(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9]/g, "");
}

// A base check in either state looked at nothing. "not_applicable" is
// different: the check ran and found its subject absent (no WordPress
// plugins detected), which can genuinely be a fix. "partial" saw only part
// of its subject (scriptInventory.ts without the headless browser lists the
// HTML's scripts but not runtime-injected ones), so its silence about a
// finding isn't a fix either.
// "not_verified" is HIBP refusing to answer for the domain (hibp.ts).
const BASE_NOT_RUN = new Set(["error", "not_configured", "partial", "not_verified"]);

/**
 * From a scan's `extended` results object (absent for passive scans) and its
 * base results (the stored results object, or ScanResults; absent on rows
 * written before this was tracked, which then behave as before: every base
 * check counted as run).
 */
export function scanCoverage(
  extended: Record<string, unknown> | null | undefined,
  base?: Record<string, unknown> | null
): ScanCoverage {
  const completedTools = new Set<string>();
  const incompleteChecks = new Set<string>();
  const customTemplatesRun = new Set<string>();
  const heldBackTools = new Set<string>();
  for (const [key, value] of Object.entries(extended ?? {})) {
    const status = (value as { status?: unknown } | null)?.status;
    // Kept apart from completedTools: the customer's templates say nothing about any other finding.
    if (key === "customNuclei") {
      const ran = (value as { templatesRun?: unknown } | null)?.templatesRun;
      if (status === "completed" && Array.isArray(ran)) for (const id of ran) if (typeof id === "string") customTemplatesRun.add(id);
      continue;
    }
    // "checked" is cloud posture's word for it.
    // The signed-in crawl rides on authCheck: if it didn't finish (credential
    // rejected, budget hit), its silence about crawl.auth.* findings isn't a fix.
    const crawlStatus = normaliseToolKey(key) === "authcheck" ? (value as { crawl?: { status?: unknown } } | null)?.crawl?.status : undefined;
    if ((status === "completed" || status === "checked") && (crawlStatus === undefined || crawlStatus === "checked")) completedTools.add(normaliseToolKey(key));
    if ((value as { activeTestingOff?: unknown } | null)?.activeTestingOff === true) heldBackTools.add(normaliseToolKey(key));
    const incomplete = (value as { incompleteChecks?: unknown } | null)?.incompleteChecks;
    if (Array.isArray(incomplete)) for (const prefix of incomplete) if (typeof prefix === "string" && prefix) incompleteChecks.add(prefix);
  }
  const failedBaseChecks = new Set<string>();
  const incompleteBaseChecks = new Set<string>();
  const unreadPaths = new Set<string>();
  const leftOut = leftOutOf(base);
  for (const [key, value] of Object.entries(base ?? {})) {
    if (key === "extended" || !value || typeof value !== "object") continue;
    const status = (value as { status?: unknown }).status;
    if (typeof status === "string" && BASE_NOT_RUN.has(status)) failedBaseChecks.add(normaliseToolKey(key));
    const incomplete = (value as { incompleteChecks?: unknown }).incompleteChecks;
    if (Array.isArray(incomplete)) for (const id of incomplete) if (typeof id === "string") incompleteBaseChecks.add(id);
    const unread = key === "crawl" ? (value as { unreadPaths?: unknown }).unreadPaths : null;
    if (Array.isArray(unread)) for (const path of unread) if (typeof path === "string") unreadPaths.add(path);
  }
  return { extendedRan: completedTools.size > 0, completedTools, heldBackTools, failedBaseChecks, incompleteChecks, incompleteBaseChecks, customTemplatesRun, ...(unreadPaths.size ? { unreadPaths } : {}), ...(leftOut?.paths.length ? { leftOutPaths: leftOut.paths, leftOutSince: leftOut.since ?? null } : {}) };
}

/** Whether `checkId` is, or extends with ":…", one of the ids a check reported it could not evaluate. */
function isIncomplete(checkId: string | undefined, incomplete: Set<string> | undefined): boolean {
  if (!checkId || !incomplete?.size) return false;
  for (const id of incomplete) if (checkId === id || checkId.startsWith(`${id}:`)) return true;
  return false;
}

// checkId namespaces that don't normalise to their tool's key in `extended`.
const TOOL_ALIASES: Record<string, string> = { apispec: "apispecinjection", httpprobe: "httpx" };
// …and the same for base checks and their key in ScanResults.
const BASE_ALIASES: Record<string, string> = { wpvdb: "wpvulndb", domain: "domainregistration", eol: "endoflife", malware: "crawl" };

function baseCheckKey(checkId: string): string {
  const prefix = normaliseToolKey(checkId.split(/[.:]/)[0]);
  return BASE_ALIASES[prefix] ?? prefix;
}

/**
 * "base", the normalised key of the extended tool that produced the finding
 * (matched from the checkId's namespace — "deep-tls.x" → "deeptls"), or
 * "extended" when an extended finding's namespace matches no tool.
 */
export function findingSource(checkId: string, fromExtended: boolean, extendedToolKeys: string[]): string {
  if (!fromExtended) return "base";
  // crawl.auth.* is produced by the authCheck tool, not the anonymous crawl,
  // and the customer's own checks run wherever nuclei does.
  const namespace = customTemplateOf(checkId) !== null ? "nuclei" : checkId.startsWith("crawl.auth.") ? "auth-check" : checkId.split(".")[0];
  const prefix = normaliseToolKey(namespace);
  const key = TOOL_ALIASES[prefix] ?? prefix;
  return extendedToolKeys.some((k) => normaliseToolKey(k) === key) ? key : "extended";
}

/** The scan tool that produced an extended finding, or null when the finding is a base check's or its tool is retired. */
export function extendedToolOf(checkId: string): ExtendedToolName | null {
  if (!isExtendedToolFinding(checkId)) return null;
  const source = findingSource(checkId, true, [...EXTENDED_TOOL_NAMES]);
  return EXTENDED_TOOL_NAMES.find((t) => normaliseToolKey(t) === source) ?? null;
}

/** Is there proof that a passive run can see this finding: one found it, or it was seen since active testing went off? */
function seenPassively(finding: { metadata?: Record<string, unknown>; lastSeenAt?: string | null }): boolean {
  return finding.metadata?.foundWithoutActiveTesting === true || (finding.lastSeenAt ? Date.parse(finding.lastSeenAt) >= Date.parse(ACTIVE_TESTING_OFF_SINCE) : false);
}

/** The checks that read many pages. A finding of theirs can be about any page, and its id often doesn't say which. */
const READS_MANY_PAGES = new Set(["zap", "katana", "crawl", "malware", "auth-check", "business-logic", "badsecrets", "jwt-analysis", "script-inventory", "webapp", "playwright"]);

/**
 * Might this finding be about a page the customer has told us never to visit?
 * When its id doesn't name the page, only a sighting since the list last grew
 * shows that it is also somewhere we still look.
 */
function mayBeOnLeftOutPage(checkId: string, paths: string[], since: string | null | undefined, lastSeenAt: string | null | undefined): boolean {
  const page = checkId.indexOf(":/");
  if (page >= 0) return matchesLeftOut(paths, checkId.slice(page + 1));
  if (!READS_MANY_PAGES.has(checkId.split(/[.:]/)[0])) return false;
  return !since || !lastSeenAt || Date.parse(lastSeenAt) < Date.parse(since);
}

/**
 * Could a scan with this coverage have detected `checkId`, a finding from
 * `source`? A tool held to its passive mode (activeTesting.ts) only counts for a
 * finding a passive run is known to see (`passive`). `lastSeenAt` is when a scan
 * last saw it, for a site with a list of pages never to visit.
 */
export function isCovered(source: string, coverage: ScanCoverage, checkId?: string, passive = false, lastSeenAt?: string | null): boolean {
  // Whatever the source says: rows from before this was tracked say "extended".
  const customTemplate = customTemplateOf(checkId);
  if (customTemplate !== null) return coverage.customTemplatesRun?.has(customTemplate) ?? false;
  if (isIncomplete(checkId, coverage.incompleteChecks)) return false;
  if (checkId && coverage.leftOutPaths && mayBeOnLeftOutPage(checkId, coverage.leftOutPaths, coverage.leftOutSince, lastSeenAt)) return false;
  // A check that moved out of the base suite: rows from before still say "base".
  if (source === "base" && isExtendedToolFinding(checkId)) return isCovered(findingSource(checkId!, true, [...EXTENDED_TOOL_NAMES]), coverage, checkId, passive, lastSeenAt);
  // An error page we could read is where an error disclosure would be, so its silence counts (crawler.ts names the ones it couldn't).
  if (source === "base" && checkId && coverage.unreadPaths?.size && baseCheckKey(checkId) === "crawl" && !checkId.startsWith("crawl.error-disclosure:") && coverage.unreadPaths.has(checkId.slice(checkId.indexOf(":") + 1))) return false;
  if (source === "base") return !checkId || (!coverage.failedBaseChecks.has(baseCheckKey(checkId)) && !isIncomplete(checkId, coverage.incompleteBaseChecks));
  if (source === "extended") return coverage.extendedRan;
  if (coverage.heldBackTools?.has(source) && !passive) return false;
  return coverage.completedTools.has(source);
}

/**
 * Could the scan that produced `results` have detected this finding? A finding
 * that a later scan didn't report only counts as fixed if that scan could have
 * seen it: an on-demand (passive) scan after a full scan never ran the active
 * tools, and a base check that errored looked at nothing. Findings with no
 * checkId can't be matched at all, so they stay as they were (detectable).
 */
export function canDetectFromResults(results: Record<string, unknown> | null | undefined): (finding: { checkId?: string; metadata?: Record<string, unknown>; lastSeenAt?: string | null }) => boolean {
  const extended = (results?.extended ?? null) as Record<string, unknown> | null;
  const coverage = scanCoverage(extended, results);
  const toolKeys = Object.keys(extended ?? {});
  return (finding) => !finding.checkId || isCovered(findingSource(finding.checkId, isExtendedToolFinding(finding.checkId), toolKeys), coverage, finding.checkId, seenPassively(finding), finding.lastSeenAt);
}

export type LifecycleDbRow = {
  owner: string;
  target_host: string;
  check_id: string;
  severity: string;
  title: string;
  source: string;
  first_seen_at: string;
  last_seen_at: string;
  last_scan_id: string | null;
  resolved_at: string | null;
  sla_warned_at: string | null;
  sla_breach_notified_at: string | null;
};

export type CurrentFinding = { checkId: string; severity: string; title: string; source: string };

/**
 * Cross-tool consolidation (findingConsolidation.ts) drops a duplicate
 * extended-tool finding into a canonical one, so the duplicate's checkId no
 * longer appears in the scan. `merged` maps each such duplicate checkId to its
 * canonical's. Old rows are handled explicitly rather than left to look "fixed":
 *   - an open duplicate row is resolved, because the canonical row now carries
 *     the issue (no stale SLA item or alert). This is bookkeeping, not a fix,
 *     and happens once per pre-existing duplicate row (none are created after);
 *   - the canonical row inherits the earliest first-seen of the duplicates it
 *     absorbed, so consolidation can never restart an SLA clock.
 */
export type MergedInto = Map<string, string>;

export type HistoricalScan = { createdAt: string; checkIds: Set<string>; coverage: ScanCoverage };

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** One entry per checkId (the most severe, if a scan reports one twice). */
export function dedupeFindings(findings: CurrentFinding[]): CurrentFinding[] {
  const byId = new Map<string, CurrentFinding>();
  for (const f of findings) {
    const seen = byId.get(f.checkId);
    if (!seen || (SEVERITY_RANK[f.severity] ?? 9) < (SEVERITY_RANK[seen.severity] ?? 9)) byId.set(f.checkId, f);
  }
  return [...byId.values()];
}

/**
 * First sync of a site: date each current finding by walking back through
 * earlier scans (newest first) while it keeps appearing. A scan that
 * couldn't have detected it is skipped rather than ending the run; one that
 * could, and didn't report it, ends it.
 */
export function backfillFirstSeen(current: CurrentFinding[], history: HistoricalScan[], scanAt: string): Map<string, string> {
  const firstSeen = new Map<string, string>();
  for (const f of current) {
    let earliest = scanAt;
    for (const scan of history) {
      if (scan.checkIds.has(f.checkId)) earliest = scan.createdAt;
      else if (isCovered(f.source, scan.coverage, f.checkId)) break;
    }
    firstSeen.set(f.checkId, earliest);
  }
  return firstSeen;
}

/**
 * The rows to upsert after one scan of one site: complete rows (never
 * partial — an upsert's missing columns would be nulled), and only rows that
 * actually change.
 */
export function planLifecycleSync(input: {
  owner: string;
  host: string;
  scanId: string;
  scanAt: string;
  existing: LifecycleDbRow[];
  current: CurrentFinding[];
  coverage: ScanCoverage;
  backfill?: Map<string, string>;
  merged?: MergedInto;
}): LifecycleDbRow[] {
  const { owner, host, scanId, scanAt, existing, coverage, backfill, merged } = input;
  const current = dedupeFindings(input.current);
  const existingById = new Map(existing.map((row) => [row.check_id, row]));
  const currentIds = new Set(current.map((f) => f.checkId));
  const scanTime = Date.parse(scanAt);
  const out: LifecycleDbRow[] = [];

  // Earliest first-seen among the still-open rows of duplicates folded into
  // each canonical (see MergedInto).
  const inheritedFirstSeen = new Map<string, string>();
  for (const [dupId, canonicalId] of merged ?? []) {
    const dupRow = existingById.get(dupId);
    if (!dupRow || dupRow.resolved_at) continue;
    const known = inheritedFirstSeen.get(canonicalId);
    if (!known || Date.parse(dupRow.first_seen_at) < Date.parse(known)) inheritedFirstSeen.set(canonicalId, dupRow.first_seen_at);
  }
  const earlier = (a: string, b: string | undefined) => (b && Date.parse(b) < Date.parse(a) ? b : a);

  for (const f of current) {
    const prior = existingById.get(f.checkId);
    const inherited = inheritedFirstSeen.get(f.checkId);
    const seen = { severity: f.severity, title: f.title, source: f.source, last_seen_at: scanAt, last_scan_id: scanId };

    if (!prior) {
      out.push({
        owner, target_host: host, check_id: f.checkId, ...seen,
        first_seen_at: earlier(backfill?.get(f.checkId) ?? scanAt, inherited),
        resolved_at: null, sla_warned_at: null, sla_breach_notified_at: null,
      });
      continue;
    }

    if (!prior.resolved_at) {
      // A severity change moves the deadline, so earlier alerts no longer
      // describe it — let the new stage alert afresh.
      const reset = prior.severity !== f.severity ? { sla_warned_at: null, sla_breach_notified_at: null } : {};
      out.push({ ...prior, ...seen, ...reset, first_seen_at: earlier(prior.first_seen_at, inherited) });
      continue;
    }

    const resolvedAgo = scanTime - Date.parse(prior.resolved_at);
    if (resolvedAgo <= REOPEN_WINDOW_DAYS * DAY_MS) {
      out.push({ ...prior, ...seen, resolved_at: null });
    } else {
      out.push({
        ...prior, ...seen,
        first_seen_at: scanAt, resolved_at: null, sla_warned_at: null, sla_breach_notified_at: null,
      });
    }
  }

  for (const prior of existing) {
    if (prior.resolved_at || currentIds.has(prior.check_id)) continue;
    const canonicalId = merged?.get(prior.check_id);
    if (canonicalId && currentIds.has(canonicalId)) {
      out.push({ ...prior, resolved_at: scanAt });
      continue;
    }
    if (isCovered(prior.source, coverage, prior.check_id, seenPassively({ lastSeenAt: prior.last_seen_at }), prior.last_seen_at)) out.push({ ...prior, resolved_at: scanAt });
  }

  return out;
}

export function hostOf(targetUrl: string): string | null {
  try {
    return new URL(targetUrl).hostname.toLowerCase();
  } catch {
    return null;
  }
}

const LIFECYCLE_COLUMNS =
  "owner, target_host, check_id, severity, title, source, first_seen_at, last_seen_at, last_scan_id, resolved_at, sla_warned_at, sla_breach_notified_at";

async function loadHistory(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  scanId: string,
  host: string,
  scanAt: string
): Promise<HistoricalScan[]> {
  const { data, error } = await supabaseAdmin
    .from("scans")
    .select("id, target_url, created_at, scan_results(results)")
    .eq("owner", ownerId)
    .eq("status", "completed")
    .neq("id", scanId)
    .lt("created_at", scanAt)
    // The host first: an account with many sites fills any limit with the others.
    .ilike("target_url", `%${host}%`)
    .order("created_at", { ascending: false })
    .limit(BACKFILL_SCAN_LIMIT);
  // Read as "no history", every finding would be saved as first seen today, for good.
  if (error) throw new Error(`could not read earlier scans: ${error.message}`);

  const history: HistoricalScan[] = [];
  for (const scan of (data ?? []) as Array<{
    target_url: string;
    created_at: string;
    scan_results: { results: { findings?: Finding[]; extended?: Record<string, unknown> } }[] | null;
  }>) {
    if (hostOf(scan.target_url) !== host) continue;
    const results = scan.scan_results?.[0]?.results;
    if (!results) continue;
    history.push({
      createdAt: scan.created_at,
      checkIds: new Set((results.findings ?? []).flatMap(findingCheckIds)),
      coverage: scanCoverage(results.extended, results),
    });
  }
  return history;
}

/** The row forgets when a finding was last fixed once it comes back, so its history (findingHistory.ts) keeps it. */
async function logReopened(supabase: SupabaseClient, ownerId: string, host: string, scanAt: string, before: LifecycleDbRow[], after: LifecycleDbRow[]): Promise<void> {
  const open = new Set(after.filter((r) => !r.resolved_at).map((r) => r.check_id));
  const items = before
    .filter((r) => r.resolved_at && open.has(r.check_id))
    .map((r) => ({ owner: ownerId, host, check_id: r.check_id, first_seen_at: r.first_seen_at, resolved_at: r.resolved_at, found_at: scanAt }));
  if (items.length > 0) await logAuditEvent(supabase, { ownerId, action: "finding.reopened", resourceType: "finding", metadata: { count: items.length, items } });
}

/**
 * Records this scan's findings against the site's lifecycle rows. Never
 * throws, and does nothing before migration 043 — the scan has already
 * succeeded, and SLA bookkeeping must never be why it looks otherwise.
 * Returns the host synced, or null if nothing was.
 */
export async function syncFindingLifecycle(
  supabaseAdmin: SupabaseClient,
  input: {
    ownerId: string;
    scanId: string;
    targetUrl: string;
    scanAt: string;
    findings: Finding[];
    extendedCheckIds: Set<string>;
    extended: Record<string, unknown> | undefined;
    baseResults?: Record<string, unknown>;
    /** Filled with the check ids this scan opened: never seen on this site before, or back after being fixed. Left empty unless a host is returned. */
    opened?: Set<string>;
  }
): Promise<string | null> {
  try {
    const host = hostOf(input.targetUrl);
    if (!host) return null;

    // Every row, or none: a row left out would look like a new finding, and
    // be written back with today as its first-seen date.
    const existing = await readAllRows<LifecycleDbRow & { id: string }>(() =>
      supabaseAdmin.from("finding_lifecycle").select(`id, ${LIFECYCLE_COLUMNS}`).eq("owner", input.ownerId).eq("target_host", host)
    );
    if (!existing.ok) {
      if (!isMissingSchemaError(existing.error)) console.error(`[findingLifecycle] load failed for scan ${input.scanId}:`, existing.error.message);
      return null;
    }

    const toolKeys = Object.keys(input.extended ?? {});
    const current: CurrentFinding[] = input.findings
      .filter((f): f is Finding & { checkId: string } => Boolean(f.checkId))
      .map((f) => ({
        checkId: f.checkId,
        severity: f.severity,
        title: f.title.slice(0, 300),
        source: findingSource(f.checkId, input.extendedCheckIds.has(f.checkId), toolKeys),
      }));

    const merged: MergedInto = new Map();
    for (const f of input.findings) {
      for (const c of f.corroboratedBy ?? []) if (f.checkId) merged.set(c.checkId, f.checkId);
    }

    // Without the id: these rows are upserted beside new ones that have none,
    // and every row in one upsert must have the same columns.
    const rows = existing.rows.map((row): LifecycleDbRow => {
      const copy: LifecycleDbRow & { id?: string } = { ...row };
      delete copy.id;
      return copy;
    });
    const backfill =
      rows.length === 0
        ? backfillFirstSeen(current, await loadHistory(supabaseAdmin, input.ownerId, input.scanId, host, input.scanAt), input.scanAt)
        : undefined;

    const upserts = planLifecycleSync({
      owner: input.ownerId,
      host,
      scanId: input.scanId,
      scanAt: input.scanAt,
      existing: rows,
      current,
      coverage: scanCoverage(input.extended, input.baseResults),
      backfill,
      merged,
    });

    for (let i = 0; i < upserts.length; i += 500) {
      const { error: upsertError } = await supabaseAdmin
        .from("finding_lifecycle")
        .upsert(upserts.slice(i, i + 500), { onConflict: "owner,target_host,check_id" });
      if (upsertError) {
        console.error(`[findingLifecycle] upsert failed for scan ${input.scanId}:`, upsertError.message);
        return null;
      }
    }
    await logReopened(supabaseAdmin, input.ownerId, host, input.scanAt, rows, upserts);
    if (input.opened) {
      const before = new Map(rows.map((r) => [r.check_id, r]));
      for (const u of upserts) {
        const prior = before.get(u.check_id);
        if (!u.resolved_at && (prior ? prior.resolved_at : u.first_seen_at === input.scanAt)) input.opened.add(u.check_id);
      }
    }
    return host;
  } catch (err) {
    console.error("[findingLifecycle] sync threw:", (err as Error).message);
    return null;
  }
}
