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
//   - Read only. It starts no scan and contacts no customer system.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { applyFilters, DEFAULT_FILTERS, loadFindingsView, type FindingRow } from "./findingsView";
import { hostOf } from "./findingLifecycle";
import { chunk, readAllRows } from "./pagedRead";
import { planGate } from "./planAccess";
import { THREAT_EXPOSURES_TIER, threatWatchEnabled } from "./threatWatch/config";

/** A monitored site with no completed scan for this long counts as not checked. The same window the asset register calls stale. */
export const RECENT_CHECK_DAYS = 14;
/** Certificates with this many days or fewer left count as expiring (estateMap.ts uses the same). */
export const CERT_EXPIRING_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

export type PulseSection = "sites" | "findings" | "certificates" | "uptime" | "threats" | "tests";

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
  /** Open findings on a flaw CISA lists as exploited in the wild. */
  knownExploited: number;
  /** Past the fix deadline; null when the plan has no deadlines. */
  overdue: number | null;
  inProgress: number;
  /** False when some open findings couldn't be read, so every count is "at least". */
  complete: boolean;
};
export type PulseCertificates = { expired: number; expiringSoon: number; unknown: number };
export type PulseUptime = { down: number; monitored: number };
export type PulseThreats = { exposed: number };
export type PulseTests = { active: number };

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
  /** Most urgent first; the order is fixed and documented. */
  attention: AttentionItem[];
  couldNotCheck: PulseSection[];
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
    knownExploited: count((r) => r.knownExploited),
    overdue: opts.slaEnabled ? count((r) => r.slaState === "breached") : null,
    inProgress: count((r) => r.status === "in_progress"),
    complete: opts.complete,
  };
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

export async function loadPulse(sb: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<Pulse> {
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
    const monitored = new Set(targets.rows.flatMap((t) => hostOf(t.target_url)?.toLowerCase() ?? []));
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

  const [sites, findings, certificates, uptime, threats, tests] = await Promise.all([
    attempt("sites", async () => {
      const { monitored, newest } = await estate;
      const found = await readAllRows<{ id: string; hostname: string }>(() => sb.from("asset_inventory").select("id, hostname").eq("owner", ownerId));
      if (!found.ok) return fail(found.error);
      return countSites(monitored, new Set(newest.keys()), found.rows.map((r) => r.hostname));
    }),
    attempt("findings", async () => {
      const [view, total] = await Promise.all([
        loadFindingsView(sb, ownerId, now),
        sb.from("finding_lifecycle").select("id", { count: "exact", head: true }).eq("owner", ownerId).is("resolved_at", null),
      ]);
      if (!view.ok) return fail({ message: view.error });
      if (!view.data.available) return null;
      if (total.error) return fail(total.error);
      // The list can stop early on a large account, so compare it with a plain count.
      const complete = view.data.detailComplete && !view.data.truncated && typeof total.count === "number" && view.data.rows.length >= total.count;
      return countFindings(view.data.rows, { slaEnabled: view.data.slaEnabled, complete });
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
      const read = await readAllRows<{ id: string; last_status: string | null }>(() => sb.from("uptime_monitors").select("id, last_status").eq("owner", ownerId));
      if (!read.ok) return isMissingSchemaError(read.error) ? null : fail(read.error);
      return read.rows.length === 0 ? null : { down: read.rows.filter((r) => r.last_status === "down").length, monitored: read.rows.length };
    }),
    attempt("threats", async () => {
      if (!threatWatchEnabled()) return null;
      const gate = await planGate(sb, ownerId, THREAT_EXPOSURES_TIER);
      if (gate === "error") return fail({ message: "plan lookup failed" });
      if (gate === "denied") return null;
      const { count, error } = await sb.from("threat_exposures").select("id", { count: "exact", head: true }).eq("owner", ownerId).eq("verdict", "exposed").in("status", ["open", "in_progress"]);
      if (error) return isMissingSchemaError(error) ? null : fail(error);
      if (typeof count !== "number") return fail({ message: "no row count returned" });
      return { exposed: count };
    }),
    attempt("tests", async () => {
      const { count, error } = await sb.from("engagements").select("id", { count: "exact", head: true }).eq("owner", ownerId).in("state", ["authorised", "in_window"]);
      if (error) return isMissingSchemaError(error) ? null : fail(error);
      if (typeof count !== "number") return fail({ message: "no row count returned" });
      return count > 0 ? { active: count } : null;
    }),
  ]);

  const parts: PulseParts = { sites, findings, certificates, uptime, threats, tests, couldNotCheck };
  return { generatedAt: now.toISOString(), ...parts, attention: attentionList(parts) };
}
