// Emerging-threat alerts — the I/O half: KEV/NVD/OSV lookups, the
// emerging_threat_alerts ledger (sql/migrations/045), and notifications. Run
// every 6 hours by src/scripts/check-emerging-threats.ts
// (.github/workflows/emerging-threats.yml). Matching logic is pure and lives
// in emergingThreats.ts.
//
// Rules this module keeps:
//   - A failed lookup is an error, never "not affected": an unreadable KEV
//     feed throws (the job exits non-zero); a failed NVD/OSV lookup skips that
//     CVE and is reported as an error, so the next run retries it.
//   - NVD not having analysed a CVE yet (no configurations, and no npm data
//     on OSV) is "pending", not an error and not "not affected" — retried
//     each run while the CVE is inside the KEV look-back window.
//   - notified_at is stamped only after at least one channel delivered the
//     alert. Only rows matched in this run are sent, so a stale row (the
//     site has since been upgraded) is never alerted on old evidence.
//   - Before migration 045 the ledger write fails with a missing-table error;
//     the run then stops quietly (migrationPending) without sending anything.
//   - Kit Watch (migration 088): a Pro customer's declared office kit is
//     matched against the same new KEV additions, as one more inventory per
//     owner. Its rows carry kit_item_id and target_host "kit:<item id>".
//     Before 088 the kit_items read fails and the run carries on without kit.
import { sendTracked, type ChatChannel } from "./chatAlertHealth";
import { keepChatAlert } from "./chatWaiting";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { EVIDENCE_STATUSES, loadScanEvidence, scansWithEvidence } from "./scanEvidence";
import { escapeHtml, sendEmail } from "./email";
import {
  KEV_LOOKBACK_DAYS,
  SCAN_LOOKBACK_DAYS,
  buildCveTechRanges,
  latestScanPerHost,
  matchHost,
  osvNpmPackages,
  recentKevAdditions,
  type CveTechRanges,
  type KevAddition,
  type NvdCveRecord,
  type OsvVulnRecord,
  type ScanCandidate,
  type ThreatMatch,
} from "./emergingThreats";
import { sendTeamsThreatAlert, teamsThreatMessage } from "./msTeams";
import { readAllRows } from "./pagedRead";
import { planIncludes, plansFor } from "./planAccess";
import { emergingThreatSteps } from "./scanners/remediationText";
import { catalogueEntry } from "./kitWatch/catalogue";
import { KIT_TECH_PREFIX, kitCpeTechs, kitObservation, kitProductName, type KitItem } from "./kitWatch/evaluate";
import { collectTechInventory } from "./scanners/techInventory";
import type { FingerprintResult } from "./scanners/fingerprint";
import type { WebAppResult } from "./scanners/webapp";
import { loadKev } from "./scanners/threatIntel";
import { sendSlackThreatAlert, slackThreatMessage, type ThreatAlertItem } from "./slack";
import { hostInventory, matchStoredHost, type HostInventory } from "./kevRecheck/match";
import { queueKevRechecks, type SiteMatch } from "./kevRecheck/service";
import { recordNotice, sitePath } from "./notices";

export const NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0";
export const OSV_VULN_API = "https://api.osv.dev/v1/vulns";
const NVD_TIMEOUT_MS = 20_000;
const OSV_TIMEOUT_MS = 10_000;
const USER_AGENT = "HebridesCyberBot/1.0 (+https://www.hebridescyber.co.uk)";
/** NVD allows 5 requests per rolling 30 s without a key, 50 with one. */
export const NVD_DELAY_MS = { withoutKey: 6_500, withKey: 700 } as const;
/** One retry after NVD's rate limiter (403/429), a server error, a timeout or a network error. */
const NVD_RETRY_DELAY_MS = 30_000;
const DAY_MS = 24 * 60 * 60 * 1000;
/** GHSA aliases followed per CVE — a CVE rarely has more than one or two. */
const MAX_GHSA_ALIASES = 5;

type Sleep = (ms: number) => Promise<void>;
const realSleep: Sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---- Lookups ------------------------------------------------------------------

type Fetched<T> = { ok: true; value: T } | { ok: false; error: string };

export async function fetchNvdCve(cveId: string, apiKey: string | undefined, sleep: Sleep = realSleep): Promise<Fetched<NvdCveRecord | null>> {
  const url = `${NVD_CVE_API}?cveId=${encodeURIComponent(cveId)}`;
  const headers: Record<string, string> = { "User-Agent": USER_AGENT };
  if (apiKey) headers.apiKey = apiKey;
  const get = () => fetch(url, { headers, signal: AbortSignal.timeout(NVD_TIMEOUT_MS) });
  try {
    let res: Response;
    try {
      res = await get();
    } catch {
      // NVD timed out twice on 2026-11-13 and failed the run; one retry first.
      await sleep(NVD_RETRY_DELAY_MS);
      res = await get();
    }
    if (res.status === 403 || res.status === 429 || res.status >= 500) {
      await sleep(NVD_RETRY_DELAY_MS);
      res = await get();
    }
    if (!res.ok) return { ok: false, error: `NVD responded ${res.status} for ${cveId}` };
    const body = (await res.json()) as { vulnerabilities?: Array<{ cve?: NvdCveRecord }> };
    if (!Array.isArray(body?.vulnerabilities)) return { ok: false, error: `NVD response for ${cveId} had no vulnerabilities array` };
    return { ok: true, value: body.vulnerabilities[0]?.cve ?? null };
  } catch (err) {
    return { ok: false, error: `NVD lookup for ${cveId} failed: ${(err as Error).message}` };
  }
}

async function fetchOsvRecord(id: string): Promise<Fetched<OsvVulnRecord | null>> {
  try {
    const res = await fetch(`${OSV_VULN_API}/${encodeURIComponent(id)}`, { signal: AbortSignal.timeout(OSV_TIMEOUT_MS) });
    if (res.status === 404) return { ok: true, value: null }; // OSV doesn't know this id
    if (!res.ok) return { ok: false, error: `OSV responded ${res.status} for ${id}` };
    return { ok: true, value: (await res.json()) as OsvVulnRecord };
  } catch (err) {
    return { ok: false, error: `OSV lookup for ${id} failed: ${(err as Error).message}` };
  }
}

/**
 * OSV's record for the CVE plus its GHSA aliases. The CVE record itself
 * carries git ranges; the npm semver ranges live on the GitHub advisory.
 */
export async function fetchOsvRecords(cveId: string): Promise<Fetched<OsvVulnRecord[]>> {
  const cve = await fetchOsvRecord(cveId);
  if (!cve.ok) return cve;
  if (!cve.value) return { ok: true, value: [] };
  const records = [cve.value];
  const aliases = (cve.value.aliases ?? []).filter((a) => /^GHSA-/.test(a)).slice(0, MAX_GHSA_ALIASES);
  for (const alias of aliases) {
    const r = await fetchOsvRecord(alias);
    if (!r.ok) return r;
    if (r.value) records.push(r.value);
  }
  return { ok: true, value: records };
}

export type CveLookup =
  | { status: "ok"; ranges: CveTechRanges; nvd: NvdCveRecord | null; osv: OsvVulnRecord[] }
  | { status: "pending"; note: string }
  | { status: "error"; note: string };

export async function lookupCve(cveId: string, apiKey: string | undefined, sleep: Sleep = realSleep): Promise<CveLookup> {
  const nvd = await fetchNvdCve(cveId, apiKey, sleep);
  if (!nvd.ok) return { status: "error", note: nvd.error };
  const osv = await fetchOsvRecords(cveId);
  if (!osv.ok) return { status: "error", note: osv.error };
  const analysed = (nvd.value?.configurations?.length ?? 0) > 0;
  if (!analysed && osvNpmPackages(osv.value).size === 0) {
    return { status: "pending", note: `${cveId}: NVD has not published affected configurations yet` };
  }
  return { status: "ok", ranges: buildCveTechRanges(cveId, nvd.value, osv.value), nvd: nvd.value, osv: osv.value };
}

// ---- Owners and scans --------------------------------------------------------------

export type OwnerContext = {
  ownerId: string;
  plan: string | null;
  status: string | null;
  isAdmin: boolean;
  slackWebhookUrl: string | null;
  teamsWebhookUrl: string | null;
};

type SubRow = { id?: string; owner: string; plan: string | null; status: string | null; slack_webhook_url: string | null; ms_teams_webhook_url: string | null };
const SUB_SELECT = "id, owner, plan, status, slack_webhook_url, ms_teams_webhook_url";

/** Owners on an active paid plan, plus admins (who may have no subscription). */
export async function loadEligibleOwners(supabase: SupabaseClient): Promise<OwnerContext[]> {
  const [subs, admins] = await Promise.all([
    readAllRows<SubRow & { id: string }>(() => supabase.from("subscriptions").select(SUB_SELECT).eq("status", "active").in("plan", [...plansFor("basic")])),
    supabase.from("users").select("id").eq("is_admin", true),
  ]);
  if (!subs.ok) throw new Error(`Could not load subscriptions: ${subs.error.message}`);
  if (admins.error) throw new Error(`Could not load admins: ${admins.error.message}`);

  const owners = new Map<string, OwnerContext>();
  const toContext = (row: SubRow, isAdmin: boolean): OwnerContext => ({
    ownerId: row.owner,
    plan: row.plan,
    status: row.status,
    isAdmin,
    slackWebhookUrl: row.slack_webhook_url,
    teamsWebhookUrl: row.ms_teams_webhook_url,
  });
  const adminIds = new Set(((admins.data ?? []) as Array<{ id: string }>).map((a) => a.id));
  for (const row of subs.rows) owners.set(row.owner, toContext(row, adminIds.has(row.owner)));

  const adminsWithoutPaidPlan = [...adminIds].filter((id) => !owners.has(id));
  if (adminsWithoutPaidPlan.length > 0) {
    const { data, error } = await supabase.from("subscriptions").select(SUB_SELECT).in("owner", adminsWithoutPaidPlan);
    if (error) throw new Error(`Could not load admin subscriptions: ${error.message}`);
    const byOwner = new Map(((data ?? []) as SubRow[]).map((r) => [r.owner, r]));
    for (const id of adminsWithoutPaidPlan) {
      const row = byOwner.get(id) ?? { owner: id, plan: null, status: null, slack_webhook_url: null, ms_teams_webhook_url: null };
      owners.set(id, toContext(row, true));
    }
  }
  return [...owners.values()];
}

export type HostScan = {
  host: string;
  scanId: string;
  scannedAt: string;
  inventory: ReturnType<typeof collectTechInventory>;
  /** Website technology and, from the network-exposure tool, service banner versions (E-79). */
  stored: HostInventory;
};

/** Each host's latest completed scan within SCAN_LOOKBACK_DAYS, with what it saw. */
export async function loadLatestHostScans(supabase: SupabaseClient, ownerId: string, now: Date): Promise<HostScan[]> {
  const since = new Date(now.getTime() - SCAN_LOOKBACK_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const scans = await readAllRows<ScanCandidate & { status: string }>(() => supabase.from("scans").select("id, target_url, created_at, status").eq("owner", ownerId).in("status", EVIDENCE_STATUSES).gte("created_at", since));
  if (!scans.ok) throw new Error(`Could not load scans: ${scans.error.message}`);

  const candidates = await scansWithEvidence(supabase, scans.rows).catch((err) => {
    throw new Error(`Could not load scan results: ${(err as Error).message}`);
  });
  const latest = latestScanPerHost(candidates);
  if (latest.size === 0) return [];
  const ids = [...latest.values()].map((s) => s.id);
  type Results = { fingerprint?: FingerprintResult; webapp?: WebAppResult; extended?: { networkExposure?: unknown } };
  const byScan = await loadScanEvidence<Results>(supabase, ids).catch((err) => {
    throw new Error(`Could not load scan results: ${(err as Error).message}`);
  });
  const out: HostScan[] = [];
  for (const [host, scan] of latest) {
    const results = byScan.get(scan.id);
    if (!results) continue; // completed without a stored result — nothing to evidence
    const stored = hostInventory(results);
    out.push({ host, scanId: scan.id, scannedAt: scan.created_at, inventory: stored.web, stored });
  }
  return out;
}

// ---- Kit Watch items ----------------------------------------------------------------

/** Kit Watch's dashboard page, where kit alerts are reviewed and marked updated. */
export const KIT_WATCH_PATH = "/dashboard/cyber-essentials/kit";

const KIT_ITEM_COLUMNS = "id, owner, catalogue_id, other_name, label, model, version";

/**
 * The owner's declared kit, for owners on Pro and up (Kit Watch's tier).
 * Empty before migration 088; any other read failure throws.
 */
export async function loadKitItems(supabase: SupabaseClient, owner: OwnerContext): Promise<KitItem[]> {
  if (!owner.isAdmin && !(owner.status === "active" && planIncludes(owner.plan, "pro"))) return [];
  const { data, error } = await supabase.from("kit_items").select(KIT_ITEM_COLUMNS).eq("owner", owner.ownerId);
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw new Error(`Could not load kit items: ${error.message}`);
  }
  return (data ?? []) as KitItem[];
}

export const kitAlertHost = (itemId: string) => `${KIT_TECH_PREFIX}${itemId}`;

/** New KEV additions matched against declared kit: one AlertItem per item and CVE. */
export function matchKitItems(items: KitItem[], evaluated: Array<{ kev: KevAddition; nvd: NvdCveRecord | null; osv: OsvVulnRecord[] }>, now: Date): AlertItem[] {
  const observed = items.map((item) => ({ item, obs: kitObservation(item) })).filter((x) => x.obs !== null);
  if (observed.length === 0) return [];
  const extra = kitCpeTechs(items);
  const ranges = evaluated.map((e) => buildCveTechRanges(e.kev.cveId, e.nvd, e.osv, extra));
  const kevById = new Map(evaluated.map((e) => [e.kev.cveId, e.kev]));
  const out: AlertItem[] = [];
  for (const { item, obs } of observed) {
    for (const match of matchHost([obs!.observation], ranges)) {
      const product = kitProductName(item);
      out.push({
        host: kitAlertHost(item.id),
        scanId: null,
        scannedAt: now.toISOString(),
        // The version as the customer wrote it: what the alert shows, and what
        // a later check compares to decide the item has moved on.
        match: { ...match, product, detectedVersion: item.version },
        kev: kevById.get(match.cveId)!,
        kit: { itemId: item.id, name: item.label ?? product, catalogueId: item.catalogue_id },
      });
    }
  }
  return out;
}

// ---- Notification content ------------------------------------------------------------

export type AlertItem = {
  host: string;
  /** The website scan that evidenced the match; null for a kit item. */
  scanId: string | null;
  scannedAt: string;
  match: ThreatMatch;
  kev: KevAddition;
  /** Set when the match is on declared office kit rather than a website. */
  kit?: { itemId: string; name: string; catalogueId: string | null };
  /**
   * E-79 (src/lib/kevRecheck/): "confirmed" when a same-day recheck still saw
   * it, "unverified" when the recheck couldn't run and the alert rests on the
   * earlier scan. Absent on alerts sent without a recheck.
   */
  recheck?: "confirmed" | "unverified";
};

/** What the same-day recheck found, in one plain sentence; null without one. */
export function recheckSentence(item: AlertItem): string | null {
  if (item.recheck === "confirmed") {
    return `We rechecked ${item.host} on ${formatDate(item.scannedAt)}, after CISA listed this vulnerability, and it is still there.`;
  }
  if (item.recheck === "unverified") {
    return `We tried to recheck ${item.host} as soon as CISA listed this vulnerability but couldn't recheck it, so this is based on our earlier scan. Please check it yourself.`;
  }
  return null;
}

/** Where an alert's "see it" link goes: the scan report, or Kit Watch. */
export function alertLink(item: AlertItem, siteUrl: string): string {
  return item.kit || !item.scanId ? `${siteUrl}${KIT_WATCH_PATH}` : `${siteUrl}/dashboard/scans/${encodeURIComponent(item.scanId)}`;
}

/** What to do, in plain English: the catalogue's steps for kit, the website steps otherwise. */
export function alertSteps(item: AlertItem): string[] {
  const entry = item.kit ? catalogueEntry(item.kit.catalogueId) : null;
  if (!entry) return emergingThreatSteps(item.match.product, item.match.reason, item.match.packagedBy);
  if (item.match.reason === "version_in_range") return entry.updateSteps;
  return [
    `Check the exact ${entry.version.label.toLowerCase()} of ${item.kit!.name} (${entry.version.hint}) and compare it with the affected versions in the advisory linked below.`,
    ...entry.updateSteps,
  ];
}

const formatDate = (iso: string) => {
  const d = new Date(iso.length === 10 ? `${iso}T00:00:00Z` : iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
};

/** Why we think this site is (or may be) affected — one plain sentence. */
export function evidenceSentence(item: AlertItem): string {
  if (item.kit) return kitEvidenceSentence(item);
  const { match, host } = item;
  const scanned = formatDate(item.scannedAt);
  const seen = match.detectedVersion ? `${match.product} ${match.detectedVersion}` : match.product;
  switch (match.reason) {
    case "version_in_range":
      return `Our latest scan of ${host} (${scanned}) saw ${seen}, which is inside the version range listed as vulnerable.`;
    case "version_unknown":
      return `Our latest scan of ${host} (${scanned}) saw ${match.product}, but we can't see which version it runs, so we can't tell whether you're affected. Please check it.`;
    case "partial_version":
      return `Our latest scan of ${host} (${scanned}) saw ${seen}, but not the exact release, and some ${match.detectedVersion}.x releases are affected. Please check your exact version.`;
    case "distro_packaged":
      return `Our latest scan of ${host} (${scanned}) saw ${seen} installed from ${match.packagedBy ?? "a Linux distribution"}'s packages. That version number is in the vulnerable range, but distributions often fix vulnerabilities without changing it, so please check your distribution's advisory.`;
    case "platform_specific":
      return `Our latest scan of ${host} (${scanned}) saw ${seen}, which is in the vulnerable range, but this vulnerability only affects particular setups (for example a specific operating system) that we can't see from outside. Please check whether yours matches.`;
  }
}

/** Why we think a kit item is (or may be) affected. */
export function kitEvidenceSentence(item: AlertItem): string {
  const { match } = item;
  const name = item.kit!.name;
  const seen = match.detectedVersion ? `${match.product} version ${match.detectedVersion}` : match.product;
  switch (match.reason) {
    case "version_in_range":
      return `You told us ${name} is ${seen}, which is inside the version range listed as vulnerable.`;
    case "version_unknown":
      return `You told us you run ${name} (${match.product}) but not which version, so we can't tell whether you're affected. Please check it, and add the version in Kit Watch so we can check it for you next time.`;
    case "partial_version":
      return `You told us ${name} is ${seen}. We can't place that exact release against the vulnerable range, so please check it against the advisory.`;
    case "distro_packaged":
    case "platform_specific":
      return `You told us ${name} is ${seen}, which is in the vulnerable range, but this flaw only affects particular setups. Please check whether yours matches.`;
  }
}

export function buildThreatAlertEmail(items: AlertItem[], siteUrl: string): { subject: string; html: string } {
  const first = items[0];
  const where = (i: AlertItem) => (i.kit ? i.kit.name : i.host);
  const anyKit = items.some((i) => i.kit);
  const anySite = items.some((i) => !i.kit);
  const subject =
    items.length === 1
      ? first.kit
        ? first.match.tier === "affected"
          ? `Actively exploited: ${first.kev.cveId} affects ${first.kit.name}`
          : `Check ${first.kit.name}: ${first.kev.cveId} is being actively exploited`
        : first.match.tier === "affected"
          ? `Actively exploited: ${first.kev.cveId} affects ${first.match.product} on ${first.host}`
          : `Check ${first.match.product} on ${first.host}: ${first.kev.cveId} is being actively exploited`
      : `${items.length} ${anyKit ? "actively" : "newly"} exploited vulnerabilities may affect ${anyKit && !anySite ? "your office kit" : anyKit ? "your sites and kit" : "your sites"}`;

  const sections = items
    .map((item) => {
      const { kev, match } = item;
      const heading = `${kev.cveId}${kev.vulnerabilityName ? `: ${kev.vulnerabilityName}` : ""}`;
      const badge =
        match.tier === "affected"
          ? `<span style="color:#b91c1c;font-weight:600;">Affected</span>`
          : `<span style="color:#b45309;font-weight:600;">Possibly affected — check your version</span>`;
      const why =
        `CISA added this to its Known Exploited Vulnerabilities catalog on ${formatDate(kev.dateAdded)}: attackers are actively exploiting it now` +
        (kev.ransomware ? ", including in ransomware campaigns." : ".");
      const steps = alertSteps(item)
        .map((s) => `<li style="margin:0 0 4px;">${escapeHtml(s)}</li>`)
        .join("");
      const cve = encodeURIComponent(kev.cveId);
      const linkText = item.kit ? `${escapeHtml(item.kit.name)} in Kit Watch` : `Latest report for ${escapeHtml(item.host)}`;
      return `
      <div style="border:1px solid #e5e7eb;border-radius:8px;padding:16px;margin:0 0 16px;">
        <p style="margin:0 0 4px;font-size:12px;color:#4b5563;">${escapeHtml(where(item))} · ${badge}</p>
        <h3 style="margin:0 0 8px;font-size:16px;">${escapeHtml(heading)}</h3>
        <p style="margin:0 0 8px;font-size:14px;line-height:1.5;">${escapeHtml(evidenceSentence(item))}</p>
        ${recheckSentence(item) ? `<p style="margin:0 0 8px;font-size:14px;line-height:1.5;">${escapeHtml(recheckSentence(item)!)}</p>` : ""}
        <p style="margin:0 0 8px;font-size:14px;line-height:1.5;"><strong>Why it matters:</strong> ${escapeHtml(why)}</p>
        <p style="margin:0 0 4px;font-size:14px;"><strong>What to do:</strong></p>
        <ol style="margin:0 0 8px;padding-left:20px;font-size:14px;line-height:1.5;">${steps}</ol>
        <p style="margin:0;font-size:13px;">
          <a href="${alertLink(item, siteUrl)}">${linkText}</a> ·
          <a href="https://nvd.nist.gov/vuln/detail/${cve}">Advisory (NVD)</a> ·
          <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${cve}">CISA catalog entry</a>
        </p>
      </div>`;
    })
    .join("");

  const html = `
    <div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="margin:0 0 8px;font-size:20px;">Newly exploited vulnerability alert</h2>
      <p style="margin:0 0 16px;color:#4b5563;font-size:14px;line-height:1.5;">
        We compare every vulnerability CISA confirms as exploited with ${anySite ? "the software and versions your latest scans saw" : ""}${anySite && anyKit ? " and " : ""}${anyKit ? "the office kit you listed in Kit Watch" : ""}.
        ${items.length === 1 ? "This one matches" : "These match"} what you run.
      </p>
      ${sections}
      <p style="margin:16px 0 0;color:#9ca3af;font-size:12px;">
        You get one alert per vulnerability per site or item. We only alert when a scan shows the affected product
        or you told us you run it; "possibly affected" means we couldn't confirm the exact version.
      </p>
    </div>
  `;
  return { subject, html };
}

// ---- The run -----------------------------------------------------------------------

export type RunOptions = {
  dryRun?: boolean;
  /**
   * KEV look-back in days. Defaults to KEV_LOOKBACK_DAYS; the script widens it
   * after a missed run (Threat Watch watermark, kevLookbackDays()), so a run
   * GitHub skipped is covered by the next. The ledger keeps alerts unique.
   */
  lookbackDays?: number;
  now?: Date;
  nvdApiKey?: string;
  siteUrl?: string;
  sleep?: Sleep;
  log?: (line: string) => void;
  /**
   * E-79 (default on): a website or service match queues a same-day recheck
   * of the host and is alerted only once the recheck confirms it (or couldn't
   * run). Off sends E-68's immediate alert on the last scan, as before;
   * KEV_RECHECK_ENABLED=false in the job's environment is the kill switch.
   * Kit Watch matches are always alerted at once: declared kit can't be scanned.
   */
  recheckSites?: boolean;
};

export type RunSummary = {
  kevAdditions: number;
  cvesEvaluated: string[];
  cvesPending: string[];
  /**
   * Lookups that failed for a CVE the next run checks again (it is still
   * inside the KEV look-back window). Not "not affected", and not yet a
   * failure: a lookup that fails on the CVE's last day in the window goes in
   * `errors` instead, so a CVE can never drop out of the window unchecked.
   */
  lookupsToRetry: string[];
  ownersChecked: number;
  hostsChecked: number;
  /** Declared Kit Watch items matched against the new additions. */
  kitItemsChecked: number;
  matches: Array<AlertItem & { ownerId: string }>;
  notified: number;
  /** E-79: same-day host rechecks queued this run (one per host, however many CVEs). */
  rechecksQueued: number;
  migrationPending: boolean;
  errors: string[];
  /**
   * Every KEV addition in the window, with its NVD/OSV ranges (null while NVD
   * hasn't analysed it or the lookup failed), for Threat Watch's KEV
   * auto-drafts (src/lib/threatWatch/job.ts).
   */
  kevCandidates: Array<{ kev: KevAddition; ranges: CveTechRanges | null }>;
};

/** Which channels an owner gets: email on every paid plan; Slack/Teams on Pro/Agency (admins exempt). */
export function channelsFor(owner: OwnerContext): { slack: boolean; teams: boolean } {
  const chatPlan = owner.isAdmin || (owner.status === "active" && planIncludes(owner.plan, "pro"));
  return { slack: chatPlan && Boolean(owner.slackWebhookUrl), teams: chatPlan && Boolean(owner.teamsWebhookUrl) };
}

export async function deliver(
  supabase: SupabaseClient,
  owner: OwnerContext,
  items: AlertItem[],
  siteUrl: string
): Promise<{ delivered: boolean; errors: string[] }> {
  const errors: string[] = [];
  let delivered = false;

  const { data: user, error: userError } = await supabase.from("users").select("email").eq("id", owner.ownerId).maybeSingle();
  if (userError) {
    errors.push(`could not read the email address of owner ${owner.ownerId}: ${userError.message}`);
  } else if (user?.email) {
    const { subject, html } = buildThreatAlertEmail(items, siteUrl);
    const sent = await sendEmail({ to: user.email as string, subject, html });
    if (sent.ok) delivered = true;
    else errors.push(`email to owner ${owner.ownerId} failed: ${sent.error}`);
  } else {
    errors.push(`owner ${owner.ownerId} has no email address on file`);
  }

  const chatItems: ThreatAlertItem[] = items.map((i) => ({
    host: i.kit ? i.kit.name : i.host,
    cveId: i.kev.cveId,
    vulnerabilityName: i.kev.vulnerabilityName,
    product: i.match.product,
    detectedVersion: i.match.detectedVersion,
    tier: i.match.tier,
    reportUrl: alertLink(i, siteUrl),
  }));
  const channels = channelsFor(owner);
  const refused: Array<[ChatChannel, object]> = [];
  if (channels.slack) {
    try {
      await sendTracked(supabase, owner.ownerId, "slack", () => sendSlackThreatAlert(owner.slackWebhookUrl!, chatItems, siteUrl), { triedAgain: true });
      delivered = true;
    } catch (err) {
      refused.push(["slack", slackThreatMessage(chatItems, siteUrl)]);
      errors.push(`Slack alert for owner ${owner.ownerId} failed: ${(err as Error).message}`);
    }
  }
  if (channels.teams) {
    try {
      await sendTracked(supabase, owner.ownerId, "teams", () => sendTeamsThreatAlert(owner.teamsWebhookUrl!, chatItems, siteUrl), { triedAgain: true });
      delivered = true;
    } catch (err) {
      refused.push(["teams", teamsThreatMessage(chatItems, siteUrl)]);
      errors.push(`Teams alert for owner ${owner.ownerId} failed: ${(err as Error).message}`);
    }
  }
  if (delivered) {
    // One no channel took is sent again by the next run.
    for (const [channel, message] of refused) await keepChatAlert(supabase, owner.ownerId, channel, message);
    await recordNotice(supabase, { owner: owner.ownerId, kind: items.every((i) => i.kit) ? "kit-watch" : "emerging-threat", title: buildThreatAlertEmail(items, siteUrl).subject, path: sitePath(alertLink(items[0], siteUrl)) });
  }
  return { delivered, errors };
}

/** The ledger row for one alert. matched_at and notified_at are deliberately absent: see recordAndNotify. */
export function ledgerRow(ownerId: string, i: AlertItem) {
  return {
    owner: ownerId,
    target_host: i.host,
    cve_id: i.kev.cveId,
    confidence: i.match.tier,
    product: i.match.product,
    detected_version: i.match.detectedVersion,
    kev_date_added: i.kev.dateAdded,
    scan_id: i.scanId,
    // Kit columns exist from migration 088; website rows don't send them, so
    // the website path keeps working before 088 is applied.
    ...(i.kit ? { kit_item_id: i.kit.itemId, cleared_at: null } : {}),
  };
}

export type RecordOutcome = { notified: number; errors: string[]; migrationPending: boolean };

/**
 * Records the matches in the ledger and alerts the owner about the ones never
 * notified before. matched_at keeps its insert default and notified_at is
 * never cleared by a re-match; notified_at is stamped only after at least one
 * channel delivered, so a failed send is retried on the next run.
 */
export async function recordAndNotify(supabase: SupabaseClient, owner: OwnerContext, items: AlertItem[], now: Date, siteUrl: string): Promise<RecordOutcome> {
  const out: RecordOutcome = { notified: 0, errors: [], migrationPending: false };
  const { data: saved, error } = await supabase
    .from("emerging_threat_alerts")
    .upsert(items.map((i) => ledgerRow(owner.ownerId, i)), { onConflict: "owner,target_host,cve_id" })
    .select("id, target_host, cve_id, notified_at");
  if (error) {
    if (isMissingSchemaError(error)) out.migrationPending = true;
    else out.errors.push(`owner ${owner.ownerId}: could not record matches: ${error.message}`);
    return out;
  }

  const unsent = new Map(
    ((saved ?? []) as Array<{ id: string; target_host: string; cve_id: string; notified_at: string | null }>)
      .filter((r) => r.notified_at === null)
      .map((r) => [`${r.target_host}|${r.cve_id}`, r.id])
  );
  const toSend = items.filter((i) => unsent.has(`${i.host}|${i.kev.cveId}`));
  if (toSend.length === 0) return out;

  const { delivered, errors } = await deliver(supabase, owner, toSend, siteUrl);
  out.errors.push(...errors);
  if (!delivered) return out; // left unstamped: the next run retries

  const ids = toSend.map((i) => unsent.get(`${i.host}|${i.kev.cveId}`)!);
  const { error: stampError } = await supabase.from("emerging_threat_alerts").update({ notified_at: now.toISOString() }).in("id", ids);
  if (stampError) out.errors.push(`owner ${owner.ownerId}: delivered but could not mark as notified: ${stampError.message}`);
  else out.notified += ids.length;
  return out;
}

export async function runEmergingThreatCheck(supabase: SupabaseClient, opts: RunOptions = {}): Promise<RunSummary> {
  const now = opts.now ?? new Date();
  const sleep = opts.sleep ?? realSleep;
  const log = opts.log ?? (() => {});
  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const summary: RunSummary = {
    kevAdditions: 0,
    cvesEvaluated: [],
    cvesPending: [],
    lookupsToRetry: [],
    ownersChecked: 0,
    hostsChecked: 0,
    kitItemsChecked: 0,
    matches: [],
    notified: 0,
    rechecksQueued: 0,
    migrationPending: false,
    errors: [],
    kevCandidates: [],
  };

  const kev = await loadKev(now.getTime());
  if (!kev) throw new Error("CISA KEV feed could not be read — nothing was checked");
  const lookbackDays = opts.lookbackDays ?? KEV_LOOKBACK_DAYS;
  const additions = recentKevAdditions(kev, now, lookbackDays);
  summary.kevAdditions = additions.length;
  log(`KEV: ${additions.length} addition(s) in the last ${lookbackDays} days.`);
  if (additions.length === 0) return summary;

  const delay = opts.nvdApiKey ? NVD_DELAY_MS.withKey : NVD_DELAY_MS.withoutKey;
  // The oldest dateAdded still inside the window: a CVE added that day isn't checked again.
  const lastChanceDay = new Date(now.getTime() - lookbackDays * DAY_MS).toISOString().slice(0, 10);
  const evaluated: Array<{ kev: KevAddition; ranges: CveTechRanges; nvd: NvdCveRecord | null; osv: OsvVulnRecord[] }> = [];
  for (const [i, addition] of additions.entries()) {
    if (i > 0) await sleep(delay);
    const result = await lookupCve(addition.cveId, opts.nvdApiKey, sleep);
    summary.kevCandidates.push({ kev: addition, ranges: result.status === "ok" ? result.ranges : null });
    if (result.status === "ok") {
      evaluated.push({ kev: addition, ranges: result.ranges, nvd: result.nvd, osv: result.osv });
      summary.cvesEvaluated.push(addition.cveId);
    } else if (result.status === "pending") {
      summary.cvesPending.push(addition.cveId);
      log(`  pending: ${result.note}`);
    } else if (addition.dateAdded > lastChanceDay) {
      summary.lookupsToRetry.push(result.note);
      log(`  retry next run: ${result.note}`);
    } else {
      summary.errors.push(`${result.note} (last check before it leaves the ${lookbackDays}-day window)`);
      log(`  skipped: ${result.note}`);
    }
  }
  if (evaluated.length === 0) return summary;
  const kevById = new Map(evaluated.map((e) => [e.kev.cveId, e.kev]));
  const cveRecords = evaluated.map((e) => ({ cveId: e.kev.cveId, nvd: e.nvd, osv: e.osv }));
  const recheckSites = opts.recheckSites ?? true;

  const owners = await loadEligibleOwners(supabase);
  for (const owner of owners) {
    summary.ownersChecked++;
    let hosts: HostScan[];
    let kit: KitItem[];
    try {
      hosts = await loadLatestHostScans(supabase, owner.ownerId, now);
      kit = await loadKitItems(supabase, owner);
    } catch (err) {
      summary.errors.push(`owner ${owner.ownerId}: ${(err as Error).message}`);
      continue;
    }
    summary.hostsChecked += hosts.length;
    summary.kitItemsChecked += kit.length;

    const siteItems: SiteMatch[] = [];
    for (const h of hosts) {
      for (const m of matchStoredHost(h.stored, cveRecords)) {
        siteItems.push({ host: h.host, scanId: h.scanId, scannedAt: h.scannedAt, match: m.match, kev: kevById.get(m.match.cveId)!, tech: m.tech, ranges: m.ranges });
      }
    }
    const kitItems = matchKitItems(kit, evaluated, now);
    if (siteItems.length === 0 && kitItems.length === 0) continue;
    summary.matches.push(...[...siteItems.map(toAlertItem), ...kitItems].map((i) => ({ ...i, ownerId: owner.ownerId })));
    if (opts.dryRun) continue;

    // E-79: websites and services are rechecked before anyone is alerted.
    let alertNow: AlertItem[] = [...siteItems.map(toAlertItem), ...kitItems];
    if (recheckSites && siteItems.length > 0) {
      const queued = await queueKevRechecks(supabase, owner.ownerId, siteItems, now);
      summary.errors.push(...queued.errors);
      summary.rechecksQueued += queued.queued;
      if (queued.migrationPending) log("exposure_rechecks does not exist yet (migration 098 pending) — alerting on the last scan instead.");
      else alertNow = kitItems;
    }
    if (alertNow.length === 0) continue;

    const outcome = await recordAndNotify(supabase, owner, alertNow, now, siteUrl);
    summary.errors.push(...outcome.errors);
    summary.notified += outcome.notified;
    if (outcome.migrationPending) {
      summary.migrationPending = true;
      log("emerging_threat_alerts does not exist yet (migration 045 pending) — nothing recorded or sent.");
      return summary;
    }
  }
  // No dispatch from here: emerging-threats.yml starts scheduled-scans.yml's
  // queue worker (it has the port tools; the light on-demand workflow doesn't)
  // from summary.rechecksQueued, and the Azure scan-worker job, once applied,
  // starts on pending rows by itself. A recheck not run within 12 hours is
  // alerted on the last scan by the sweep.
  return summary;
}

/** A site match as the plain alert item E-68's ledger and email take. */
function toAlertItem(m: SiteMatch): AlertItem {
  return { host: m.host, scanId: m.scanId, scannedAt: m.scannedAt, match: m.match, kev: m.kev };
}
