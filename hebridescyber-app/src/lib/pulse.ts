// Pulse: the whole estate on one screen, for the top of the Overview. Counts
// across every site, not just the newest scan, each with one documented
// meaning (docs/PULSE.md), and a short list of what needs attention.
//
// Rules this file keeps:
//   - A section we couldn't read is null and named in `couldNotCheck`. It is
//     never a zero, which would read as "nothing wrong".
//   - A section the account doesn't use (no uptime monitors, no Threat Watch)
//     is null too, and isn't named: there is nothing to check.
//   - No estate-wide score. Averaging sites would let ten quiet ones hide a
//     bad one, so Pulse shows counts and says what each one is.
//   - A team member never sees what only the owner may (`shared`).
//   - With a tag, every count is of that part alone, and a section that can't be
//     split by tag is left out.
//   - Read only. It starts no scan and contacts no customer system.
import type { SupabaseClient } from "@supabase/supabase-js";
import { assetRegisterEnabled, assetRegisterGate, visibleKinds } from "./assetRegister/access";
import type { AssetKind } from "./assetRegister/keys";
import { STALE_DAYS } from "./assetRegister/sync";
import { isMissingSchemaError } from "./dbErrors";
import { driftEvents, loadFindingHistory, type DriftEvent, type DriftLifecycleRow } from "./estateDrift";
import type { TriageIndex } from "./findingTriage";
import { applyFilters, DEFAULT_FILTERS, loadFindingsView, type FindingRow } from "./findingsView";
import { hostOf } from "./findingLifecycle";
import { inScope, type PulseScope } from "./pulseTags";
import { chunk, readAllRows } from "./pagedRead";
import { planGate } from "./planAccess";
import { THREAT_EXPOSURES_TIER, threatWatchEnabled } from "./threatWatch/config";
import { TIME_TO_FIX_DAYS, timeToFix, type TimeToFix } from "./timeToFix";

/** A monitored site with no completed scan for this long counts as not checked. The same window the asset register calls stale. */
export const RECENT_CHECK_DAYS = 14;
/** Certificates with this many days or fewer left count as expiring (estateMap.ts uses the same). */
export const CERT_EXPIRING_DAYS = 30;
/** "Since last week". */
export const CHANGE_DAYS = 7;
/** An uptime reading older than this isn't "now". Readings are taken every 15 minutes. */
export const UPTIME_FRESH_HOURS = 6;
/** The most events sent with the change; the counts always cover them all. */
export const MAX_CHANGE_EVENTS = 20;
const DAY_MS = 24 * 60 * 60 * 1000;

export type PulseSection = "sites" | "findings" | "deadlines" | "certificates" | "uptime" | "threats" | "tests" | "change" | "cameBack" | "timeToFix" | "assets";

export type PulseSites = {
  /** Distinct hosts on the monitored list. */
  monitored: number;
  checkedRecently: number;
  notChecked: number;
  /** Hostnames our scans have found that aren't on the monitored list. Found, not proved to be yours. */
  foundNotMonitored: number;
};
export type PulseFindings = {
  open: number;
  critical: number;
  high: number;
  /** For information only. Counted in `open`, and left out of what was found and fixed. */
  info: number;
  /** Open findings on a flaw CISA lists as exploited in the wild. */
  knownExploited: number;
  /** Past the fix deadline; null when the plan has no deadlines. */
  overdue: number | null;
  inProgress: number;
  /** Accepted rather than fixed, by someone on the account. Not counted as open. */
  accepted: number;
  /** Snoozed, or marked as a false positive. Not counted as open. */
  setAside: number;
  /** False when some open findings couldn't be read, so every count is "at least". */
  complete: boolean;
};
export type PulseCertificates = { expired: number; expiringSoon: number; unknown: number };
/** notKnown: paused, not yet read, or last read too long ago to be about now. */
export type PulseUptime = { down: number; monitored: number; notKnown: number };
/** exposed: confirmed and still to fix. unsettled: possible, accepted, waiting for a check, or the check failed. */
export type PulseThreats = { exposed: number; unsettled: number };
export type PulseTests = { active: number };
export type PulseChange = {
  since: string;
  /** First seen in the window. One that was fixed over a week before and came back counts again. */
  found: number;
  fixed: number;
  /** The newest of the findings counted above. */
  events: DriftEvent[];
};
export type CameBackItem = { host: string; checkId: string; severity: string; title: string; goneAt: string; backAt: string };
/** Findings a scan stopped seeing and then saw again, in the same window as the change, and still open. */
export type PulseCameBack = { count: number; items: CameBackItem[] };
export type PulseTimeToFix = TimeToFix & { days: number };
export type PulseAssets = {
  /** Everything in the asset register this account can see and hasn't retired. */
  known: number;
  /** seenRecently is null for kit: you list it, and nothing we run looks for it. */
  byKind: Array<{ kind: AssetKind; known: number; seenRecently: number | null }>;
};

export type AttentionKey = "exploited" | "threats" | "certs_expired" | "sites_down" | "overdue" | "critical" | "certs_expiring" | "sites_not_checked" | "high";
export type AttentionItem = { key: AttentionKey; count: number; text: string; href: string };

export type Pulse = {
  generatedAt: string;
  sites: PulseSites | null;
  findings: PulseFindings | null;
  certificates: PulseCertificates | null;
  uptime: PulseUptime | null;
  threats: PulseThreats | null;
  tests: PulseTests | null;
  change: PulseChange | null;
  cameBack?: PulseCameBack | null;
  timeToFix: PulseTimeToFix | null;
  assets: PulseAssets | null;
  /** Most urgent first; the order is fixed and documented. */
  attention: AttentionItem[];
  couldNotCheck: PulseSection[];
  /** Read by a team member: uptime, tests and devices are the owner's alone, so they are left out and never called clear. */
  shared?: true;
  /** Only what carries one tag, or none. Penetration tests can't be split by tag, so they are left out. */
  filtered?: true;
};

export type PulseParts = Omit<Pulse, "generatedAt" | "attention">;

/** Pure: sites and what our scans have found around them. Hosts are compared in lower case. */
export function countSites(monitored: ReadonlySet<string>, checked: ReadonlySet<string>, found: readonly string[]): PulseSites {
  const checkedRecently = [...monitored].filter((h) => checked.has(h)).length;
  const others = new Set(found.map((h) => h.toLowerCase()).filter((h) => !monitored.has(h)));
  return { monitored: monitored.size, checkedRecently, notChecked: monitored.size - checkedRecently, foundNotMonitored: others.size };
}

/** Pure: findings nobody has accepted, dismissed or snoozed, the same "open" as the Findings page. */
export function countFindings(rows: FindingRow[], opts: { slaEnabled: boolean; complete: boolean }): PulseFindings {
  const open = applyFilters(rows, DEFAULT_FILTERS);
  const count = (test: (r: FindingRow) => boolean) => open.filter(test).length;
  return {
    open: open.length,
    critical: count((r) => r.severity === "critical"),
    high: count((r) => r.severity === "high"),
    info: count((r) => r.severity === "info"),
    knownExploited: count((r) => r.knownExploited),
    overdue: opts.slaEnabled ? count((r) => r.slaState === "breached") : null,
    inProgress: count((r) => r.status === "in_progress"),
    accepted: rows.filter((r) => r.triage?.state === "accepted_risk").length,
    setAside: rows.filter((r) => r.triage && r.triage.state !== "accepted_risk").length,
    complete: opts.complete,
  };
}

/** Pure: an old "up" or "down" is not a reading of now. */
export function countUptime(rows: ReadonlyArray<{ last_status: string | null; last_checked_at: string | null }>, now: Date): PulseUptime {
  const fresh = rows.filter((r) => now.getTime() - Date.parse(r.last_checked_at ?? "") <= UPTIME_FRESH_HOURS * 60 * 60 * 1000);
  const down = fresh.filter((r) => r.last_status === "down").length;
  return { down, monitored: rows.length, notKnown: rows.length - down - fresh.filter((r) => r.last_status === "up").length };
}

const TO_FIX = new Set(["open", "in_progress"]);
const NOT_SETTLED = new Set([...TO_FIX, "patched_unverified", "risk_requested", "risk_accepted"]);

/** Pure: fixed, gone and not-affected exposures count nowhere. */
export function countThreats(rows: ReadonlyArray<{ verdict: string; status: string | null }>): PulseThreats {
  const exposed = rows.filter((r) => r.verdict === "exposed" && TO_FIX.has(r.status ?? "")).length;
  const all = rows.filter((r) => r.verdict === "error" || (r.verdict !== "not_seen" && NOT_SETTLED.has(r.status ?? ""))).length;
  return { exposed, unsettled: all - exposed };
}

/** Pure: from each monitored host's newest scan. The days left are worked out now, not taken from the day of the scan. */
export function countCertificates(monitored: ReadonlySet<string>, expiresAt: ReadonlyMap<string, string>, now: Date): PulseCertificates {
  const out: PulseCertificates = { expired: 0, expiringSoon: 0, unknown: 0 };
  for (const host of monitored) {
    const at = Date.parse(expiresAt.get(host) ?? "");
    if (!Number.isFinite(at)) out.unknown++;
    else if (at <= now.getTime()) out.expired++;
    else if (at - now.getTime() <= CERT_EXPIRING_DAYS * DAY_MS) out.expiringSoon++;
  }
  return out;
}

type ReopenedLog = { id: string; metadata: { items?: Array<{ owner?: string; host?: string; check_id?: string; resolved_at?: string; found_at?: string }> } | null };

/** Pure: each open finding once, by its latest return. The same findings are left out as from the change. */
export function countCameBack(logs: readonly ReopenedLog[], ownerId: string, history: { lifecycle: readonly DriftLifecycleRow[]; triage: TriageIndex }, since: Date): PulseCameBack {
  const key = (host: string, checkId: string) => `${host} ${checkId}`;
  const open = new Map(history.lifecycle.filter((r) => !r.resolved_at && r.severity !== "info" && history.triage.get(r.target_host, r.check_id)?.state !== "false_positive").map((r) => [key(r.target_host, r.check_id), r]));
  const latest = new Map<string, CameBackItem>();
  for (const item of logs.flatMap((l) => l.metadata?.items ?? [])) {
    if (item.owner !== ownerId || !item.host || !item.check_id || !item.resolved_at || !item.found_at || !(Date.parse(item.found_at) >= since.getTime())) continue;
    const k = key(item.host, item.check_id);
    const row = open.get(k);
    if (!row || Date.parse(latest.get(k)?.backAt ?? "") >= Date.parse(item.found_at)) continue;
    latest.set(k, { host: item.host, checkId: item.check_id, severity: row.severity, title: row.title, goneAt: item.resolved_at, backAt: item.found_at });
  }
  const items = [...latest.values()].sort((a, b) => Date.parse(b.backAt) - Date.parse(a.backAt));
  return { count: items.length, items: items.slice(0, MAX_CHANGE_EVENTS) };
}

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

/** Pure: what needs a person, most urgent first. Being attacked now, then broken now, then late, then due. */
export function attentionList(p: PulseParts): AttentionItem[] {
  const f = p.findings;
  const items: Array<AttentionItem | null> = [
    f && { key: "exploited", count: f.knownExploited, text: plural(f.knownExploited, "open finding on a flaw attackers are using now", "open findings on flaws attackers are using now"), href: "/dashboard/findings?sort=priority" },
    p.threats && { key: "threats", count: p.threats.exposed, text: plural(p.threats.exposed, "exposure to a tracked threat still to fix", "exposures to tracked threats still to fix"), href: "/dashboard/threats" },
    p.certificates && { key: "certs_expired", count: p.certificates.expired, text: plural(p.certificates.expired, "certificate has expired", "certificates have expired"), href: "/dashboard/assets" },
    p.uptime && { key: "sites_down", count: p.uptime.down, text: plural(p.uptime.down, "site is down", "sites are down"), href: "/dashboard/scans" },
    f && f.overdue !== null ? { key: "overdue", count: f.overdue, text: plural(f.overdue, "finding is past its fix deadline", "findings are past their fix deadline"), href: "/dashboard/sla" } : null,
    f && { key: "critical", count: f.critical, text: plural(f.critical, "critical finding is open", "critical findings are open"), href: "/dashboard/findings?sort=priority" },
    p.certificates && { key: "certs_expiring", count: p.certificates.expiringSoon, text: plural(p.certificates.expiringSoon, `certificate expires within ${CERT_EXPIRING_DAYS} days`, `certificates expire within ${CERT_EXPIRING_DAYS} days`), href: "/dashboard/assets" },
    p.sites && { key: "sites_not_checked", count: p.sites.notChecked, text: plural(p.sites.notChecked, `monitored site has no completed scan in ${RECENT_CHECK_DAYS} days`, `monitored sites have no completed scan in ${RECENT_CHECK_DAYS} days`), href: "/dashboard/scans" },
    f && { key: "high", count: f.high, text: plural(f.high, "high-severity finding is open", "high-severity findings are open"), href: "/dashboard/findings?sort=priority" },
  ];
  return items.filter((i): i is AttentionItem => i !== null && i.count > 0);
}

type ScanRow = { id: string; target_url: string; created_at: string };
type TlsRow = { id: string; target_url: string; scan_results: unknown };

/** null = not used by this account; throws when it couldn't be read. */
type Loader<T> = () => Promise<T | null>;

const fail = (error: { message: string }): never => {
  throw new Error(error.message);
};

export async function loadPulse(sb: SupabaseClient, ownerId: string, now: Date = new Date(), opts: { changeDays?: number; shared?: boolean; scope?: PulseScope | null } = {}): Promise<Pulse> {
  const { changeDays = CHANGE_DAYS, shared = false, scope = null } = opts;
  const couldNotCheck: PulseSection[] = [];
  const attempt = async <T>(section: PulseSection, load: Loader<T>): Promise<T | null> => {
    try {
      return await load();
    } catch (err) {
      console.error(`[pulse] ${section} could not be read:`, (err as Error).message);
      couldNotCheck.push(section);
      return null;
    }
  };

  // Shared by sites and certificates: the monitored hosts, and each one's newest completed scan in the window.
  const estate = (async () => {
    const since = new Date(now.getTime() - RECENT_CHECK_DAYS * DAY_MS).toISOString();
    const [targets, scans] = await Promise.all([
      readAllRows<{ id: string; target_url: string }>(() => sb.from("monitored_targets").select("id, target_url").eq("owner", ownerId)),
      readAllRows<ScanRow>(() => sb.from("scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed").gte("created_at", since)),
    ]);
    if (!targets.ok) return fail(targets.error);
    if (!scans.ok) return fail(scans.error);
    const monitored = new Set(targets.rows.filter((t) => inScope(scope, t.target_url)).flatMap((t) => hostOf(t.target_url)?.toLowerCase() ?? []));
    const newest = new Map<string, ScanRow>();
    for (const scan of scans.rows) {
      const host = hostOf(scan.target_url)?.toLowerCase();
      if (!host || !monitored.has(host)) continue;
      const seen = newest.get(host);
      if (!seen || scan.created_at > seen.created_at) newest.set(host, scan);
    }
    return { monitored, newest };
  })();
  estate.catch(() => {}); // reported by each section that needs it

  // Shared by the week's change and time to fix.
  const history = (async () => {
    const loaded = await loadFindingHistory(sb, ownerId, new Date(now.getTime() - TIME_TO_FIX_DAYS * DAY_MS), now);
    if (!loaded.ok) return fail({ message: loaded.error });
    if (!loaded.available) return null;
    return scope ? { ...loaded, lifecycle: loaded.lifecycle.filter((r) => scope.hasHost(r.target_host)) } : loaded;
  })();
  history.catch(() => {}); // reported by each section that needs it

  const [sites, findings, certificates, uptime, threats, tests, change, cameBack, fixTime, assets] = await Promise.all([
    attempt("sites", async () => {
      const { monitored, newest } = await estate;
      const found = await readAllRows<{ id: string; hostname: string }>(() => sb.from("asset_inventory").select("id, hostname").eq("owner", ownerId).neq("review_state", "rejected"));
      if (!found.ok) return fail(found.error);
      return countSites(monitored, new Set(newest.keys()), found.rows.filter((r) => !scope || scope.hasHost(r.hostname)).map((r) => r.hostname));
    }),
    attempt("findings", async () => {
      const [view, total] = await Promise.all([
        loadFindingsView(sb, ownerId, now),
        sb.from("finding_lifecycle").select("id", { count: "exact", head: true }).eq("owner", ownerId).is("resolved_at", null),
      ]);
      if (!view.ok) return fail({ message: view.error });
      if (!view.data.available) return null;
      if (total.error) return fail(total.error);
      if (view.data.deadlinesUnread) couldNotCheck.push("deadlines");
      // The list can stop early on a large account, so compare it with a plain count.
      const complete = view.data.detailComplete && !view.data.truncated && typeof total.count === "number" && view.data.rows.length >= total.count;
      return countFindings(scope ? view.data.rows.filter((r) => scope.hasHost(r.host)) : view.data.rows, { slaEnabled: view.data.slaEnabled, complete });
    }),
    attempt("certificates", async () => {
      const { monitored, newest } = await estate;
      if (monitored.size === 0) return null;
      const expires = new Map<string, string>();
      for (const ids of chunk([...newest.values()].map((s) => s.id))) {
        const { data, error } = await sb.from("scans").select("id, target_url, scan_results(tls:results->tls)").eq("owner", ownerId).in("id", ids).limit(ids.length);
        if (error) return fail(error);
        for (const scan of (data ?? []) as TlsRow[]) {
          const result = (Array.isArray(scan.scan_results) ? scan.scan_results[0] : scan.scan_results) as { tls?: { status?: string; certificateExpiresAt?: string } | null } | null;
          const host = hostOf(scan.target_url)?.toLowerCase();
          if (host && result?.tls?.status === "checked" && result.tls.certificateExpiresAt) expires.set(host, result.tls.certificateExpiresAt);
        }
      }
      return countCertificates(monitored, expires, now);
    }),
    attempt("uptime", async () => {
      if (shared) return null;
      const read = await readAllRows<{ id: string; target_url: string; last_status: string | null; last_checked_at: string | null }>(() => sb.from("uptime_monitors").select("id, target_url, last_status, last_checked_at").eq("owner", ownerId));
      if (!read.ok) return isMissingSchemaError(read.error) ? null : fail(read.error);
      const watched = read.rows.filter((r) => inScope(scope, r.target_url));
      return watched.length === 0 ? null : countUptime(watched, now);
    }),
    attempt("threats", async () => {
      if (!threatWatchEnabled()) return null;
      const gate = await planGate(sb, ownerId, THREAT_EXPOSURES_TIER);
      if (gate === "error") return fail({ message: "plan lookup failed" });
      if (gate === "denied") return null;
      const read = await readAllRows<{ id: string; asset_id: string; verdict: string; status: string | null }>(() => sb.from("threat_exposures").select("id, asset_id, verdict, status").eq("owner", ownerId).neq("verdict", "not_seen"));
      if (!read.ok) return isMissingSchemaError(read.error) ? null : fail(read.error);
      if (!scope) return countThreats(read.rows);
      const assets = await readAllRows<{ id: string; kind: string; asset_key: string }>(() => sb.from("threat_assets").select("id, kind, asset_key").eq("owner", ownerId));
      if (!assets.ok) return fail(assets.error);
      const inside = new Set(assets.rows.filter(scope.hasThreatAsset).map((a) => a.id));
      return countThreats(read.rows.filter((r) => inside.has(r.asset_id)));
    }),
    attempt("tests", async () => {
      if (shared || scope) return null;
      const { count, error } = await sb.from("engagements").select("id", { count: "exact", head: true }).eq("owner", ownerId).in("state", ["authorised", "in_window"]);
      if (error) return isMissingSchemaError(error) ? null : fail(error);
      if (typeof count !== "number") return fail({ message: "no row count returned" });
      return count > 0 ? { active: count } : null;
    }),
    attempt("change", async () => {
      const h = await history;
      if (!h) return null;
      const since = new Date(now.getTime() - changeDays * DAY_MS);
      const events = driftEvents({ lifecycle: h.lifecycle, triage: h.triage, since, until: now });
      const found = events.filter((e) => e.kind === "found").length;
      return { since: since.toISOString(), found, fixed: events.length - found, events: events.slice(0, MAX_CHANGE_EVENTS) };
    }),
    attempt("cameBack", async () => {
      const h = await history.catch(() => null); // already reported by the change
      if (!h) return null;
      const since = new Date(now.getTime() - changeDays * DAY_MS);
      // The row forgets it was ever fixed once a finding returns; the log keeps it (findingLifecycle.ts).
      const logs = await readAllRows<ReopenedLog>(() => sb.from("audit_logs").select("id, metadata").eq("owner", ownerId).eq("action", "finding.reopened").gte("created_at", since.toISOString()));
      if (!logs.ok) return fail(logs.error);
      return countCameBack(logs.rows, ownerId, h, since);
    }),
    attempt("timeToFix", async () => {
      const h = await history;
      if (!h) return null;
      return { days: TIME_TO_FIX_DAYS, ...timeToFix(h.lifecycle, (r) => h.triage.get(r.target_host, r.check_id)?.state === "false_positive") };
    }),
    attempt("assets", async () => {
      if (!assetRegisterEnabled()) return null;
      const gate = await assetRegisterGate(sb, ownerId);
      if (gate === "error") return fail({ message: "plan lookup failed" });
      if (gate === "denied") return null;
      const { kinds, complete } = await visibleKinds(sb, ownerId, shared ? "member" : "owner");
      if (!complete) return fail({ message: "plan lookup failed" });
      const read = await readAllRows<{ id: string; kind: AssetKind; status: string }>(() => sb.from("assets").select("id, kind, status").eq("owner", ownerId).in("kind", kinds).neq("status", "retired"));
      if (!read.ok) return isMissingSchemaError(read.error) ? null : fail(read.error);
      const listed = scope ? read.rows.filter((a) => scope.hasAsset(a.id)) : read.rows;
      const byKind = kinds.flatMap((kind) => {
        const own = listed.filter((a) => a.kind === kind);
        return own.length === 0 ? [] : [{ kind, known: own.length, seenRecently: STALE_DAYS[kind] === null ? null : own.filter((a) => a.status === "active").length }];
      });
      return { known: listed.length, byKind };
    }),
  ]);

  const parts: PulseParts = { sites, findings, certificates, uptime, threats, tests, change, cameBack, timeToFix: fixTime, assets, couldNotCheck };
  return { generatedAt: now.toISOString(), ...parts, attention: attentionList(parts), ...(shared && { shared: true as const }), ...(scope && { filtered: true as const }) };
}
