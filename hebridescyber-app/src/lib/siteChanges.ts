// What changed on each site from one scan to the next: hostnames,
// certificates, DNS, software and open ports. Read back from the scans we
// already keep (scan_results) and asset_inventory, so it needs no table and
// covers scans from before it existed.
//
// Rules:
//   - A check that failed is a gap, never a change. The next good result is
//     compared with the last good one, so nothing is lost either.
//   - A site's first good result is its baseline, not a list of new things.
//   - No port answering at all means we couldn't reach the host (we had just
//     loaded its web page), not that every service closed.
//   - dns.ts reads a failed lookup as "no record", so only a record that
//     differs is reported here, never one appearing or vanishing. The alert in
//     attackSurfaceMonitor.ts does its own lookups and covers those.
//   - The deep port scan (networkExposure) looks at far more ports than the
//     everyday one, so each is compared only with its own earlier results.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { hostOf } from "./findingLifecycle";
import { readAllRows } from "./pagedRead";
import type { DnsResult } from "./scanners/dns";
import type { FingerprintResult } from "./scanners/fingerprint";
import type { PortsResult } from "./scanners/ports";
import type { TlsResult } from "./scanners/tls";

export type ChangeKind = "host" | "certificate" | "dns" | "software" | "port";
export type SiteChange = { site: string; at: string; kind: ChangeKind; text: string };
/** A scan that couldn't check something it had checked before. */
export type SiteGap = { site: string; at: string; kinds: ChangeKind[] };

type DeepPorts = { status: string; ports?: Array<{ port: number; service: string }> };
export type ScanEvidence = {
  ports?: PortsResult | null;
  fingerprint?: FingerprintResult | null;
  tls?: TlsResult | null;
  dns?: DnsResult | null;
  networkExposure?: DeepPorts | null;
  /** The site's IPv4 addresses (recon.ts). */
  ips?: string[] | null;
};
export type SiteEvidence = ScanEvidence & { site: string; at: string };

/** The part of a scan's stored results this file reads. */
export const EVIDENCE_SELECT =
  "scan_id, ports:results->ports, fingerprint:results->fingerprint, tls:results->tls, dns:results->dns, ips:results->recon->ips, networkExposure:results->extended->networkExposure";

// ---- One scan's evidence; null means "couldn't tell" --------------------------

type Ports = Map<number, string>;
type Software = Map<string, { version: string | null; sure: boolean }>;

const portMap = (list: Array<{ port: number; service: string }> | undefined): Ports | null => (list?.length ? new Map(list.map((p) => [p.port, p.service])) : null);
const everydayPorts = (e: ScanEvidence): Ports | null => (e.ports?.status === "checked" ? portMap(e.ports.openPorts) : null);
const deepPorts = (e: ScanEvidence): Ports | null => (e.networkExposure?.status === "completed" ? portMap(e.networkExposure.ports) : null);

/** Null for an error page too: it shows the error page's software, not the site's. */
function software(e: ScanEvidence): Software | null {
  if (e.fingerprint?.status !== "checked" || e.fingerprint.httpStatus) return null;
  return new Map(e.fingerprint.technologies.map((t) => [t.name, { version: t.version, sure: t.confidence !== "low" }]));
}

type Certificate = { id: string; issuer: string; expires: string };
function certificate(e: ScanEvidence): Certificate | null {
  const t = e.tls;
  if (t?.status !== "checked" || !("certificateExpiresAt" in t) || !t.certFingerprint) return null;
  return { id: t.certFingerprint, issuer: t.issuer, expires: t.certificateExpiresAt };
}

type DnsRecords = Record<"SPF record" | "DMARC record" | "Mail servers", string | null>;
function dnsRecords(e: ScanEvidence): DnsRecords | null {
  if (e.dns?.status !== "checked") return null;
  return { "SPF record": e.dns.spf?.record ?? null, "DMARC record": e.dns.dmarc?.record ?? null, "Mail servers": e.dns.mxHosts?.length ? [...e.dns.mxHosts].sort().join(", ") : null };
}

// ---- The history ---------------------------------------------------------------

const portName = (port: number, service: string) => `Port ${port} (${service})`;

function certificateText(c: Certificate): string {
  const expires = new Date(c.expires);
  const until = Number.isNaN(expires.getTime()) ? "" : `, valid until ${expires.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })}`;
  return `New certificate from ${c.issuer}${until}`;
}

/** Changes and gaps from scans in the order they ran, newest first. The first scan of each site only sets what the next is compared with. */
export function buildSiteChanges(scans: SiteEvidence[]): { changes: SiteChange[]; gaps: SiteGap[] } {
  const last = new Map<string, { everyday?: Ports; deep?: Ports; software?: Software; certificate?: Certificate; dns?: DnsRecords; found?: ScanEvidence[] }>();
  const changes: SiteChange[] = [];
  const gaps: SiteGap[] = [];

  for (const scan of scans) {
    const before = last.get(scan.site) ?? {};
    const add = (kind: ChangeKind, text: string) => changes.push({ site: scan.site, at: scan.at, kind, text });
    const now = { everyday: everydayPorts(scan), deep: deepPorts(scan), software: software(scan), certificate: certificate(scan), dns: dnsRecords(scan) };

    const reported = new Set<number>();
    const closed: number[] = [];
    for (const [mine, other] of [["everyday", "deep"], ["deep", "everyday"]] as const) {
      const [was, is] = [before[mine], now[mine]];
      if (!was || !is) continue;
      for (const [port, service] of is) {
        if (was.has(port) || before[other]?.has(port) || reported.has(port)) continue;
        reported.add(port);
        add("port", `${portName(port, service)} now answers`);
      }
      for (const [port, service] of was) {
        if (is.has(port) || now[other]?.has(port) || reported.has(port)) continue;
        reported.add(port);
        closed.push(port);
        add("port", `${portName(port, service)} no longer answers`);
      }
    }

    if (before.software && now.software) {
      for (const [name, t] of now.software) {
        const was = before.software.get(name);
        if (!was) {
          if (t.sure) add("software", `${name}${t.version ? ` ${t.version}` : ""} seen for the first time`);
        } else if (was.version && t.version && was.version !== t.version) add("software", `${name} changed from ${was.version} to ${t.version}`);
      }
      for (const [name, t] of before.software) if (t.sure && !now.software.has(name)) add("software", `${name} is no longer seen`);
    }

    if (before.certificate && now.certificate && before.certificate.id !== now.certificate.id) add("certificate", certificateText(now.certificate));

    const dns = now.dns && { ...now.dns };
    if (dns) {
      for (const label of Object.keys(dns) as Array<keyof DnsRecords>) {
        const was = before.dns?.[label];
        if (was && dns[label] && was !== dns[label]) add("dns", `${label} changed from ${was} to ${dns[label]}`);
        dns[label] ??= was ?? null;
      }
    }

    const found = before.found ?? [];
    const moved = movedAddress(scan, found);
    if (moved) add("dns", `The site moved to a different network: ${moved.now.join(", ")} (before: ${moved.before.join(", ")})`);

    const missing: ChangeKind[] = [];
    if (before.everyday && !now.everyday) missing.push("port");
    if (before.software && !now.software) missing.push("software");
    if (before.certificate && !now.certificate) missing.push("certificate");
    if (before.dns && !now.dns) missing.push("dns");
    if (missing.length > 0) gaps.push({ site: scan.site, at: scan.at, kinds: missing });

    // One kind of scan saw it close, so the other's older sighting no longer counts: it would be reported twice, or hide it opening again.
    const without = (ports: Ports | undefined) => ports && new Map([...ports].filter(([port]) => !closed.includes(port)));
    last.set(scan.site, {
      everyday: now.everyday ?? without(before.everyday),
      deep: now.deep ?? without(before.deep),
      software: now.software ?? before.software,
      certificate: now.certificate ?? before.certificate,
      dns: dns ?? before.dns,
      found: scan.ips?.length ? [{ ips: scan.ips }, ...found].slice(0, ADDRESS_SCANS) : found,
    });
  }
  return { changes: newestFirst(changes), gaps: newestFirst(gaps) };
}

function newestFirst<T extends { at: string }>(items: T[]): T[] {
  return [...items].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
}

// ---- What an alert is about -------------------------------------------------------

export type FirstSeen = { ports: Array<{ port: number; service: string }>; software: string[] };
/** A website answering on these is expected, so not worth an email. */
const WEB_PORTS = new Set([80, 443]);

/** Ports and software in this scan that none of the earlier ones saw. Several earlier scans, so one that comes and goes isn't new each time. */
export function firstSeenServices(current: ScanEvidence, earlier: ScanEvidence[]): FirstSeen {
  const seenPorts = new Set(earlier.flatMap((e) => [...(everydayPorts(e)?.keys() ?? []), ...(deepPorts(e)?.keys() ?? [])]));
  const fresh: Ports = new Map();
  for (const read of [everydayPorts, deepPorts]) {
    if (!earlier.some((e) => read(e))) continue;
    for (const [port, service] of read(current) ?? []) if (!WEB_PORTS.has(port) && !seenPorts.has(port)) fresh.set(port, service);
  }
  const earlierSoftware = earlier.map(software).filter((s): s is Software => s !== null);
  const newSoftware = earlierSoftware.length === 0 ? [] : [...(software(current) ?? [])].filter(([name, t]) => t.sure && !earlierSoftware.some((s) => s.has(name)));
  return {
    ports: [...fresh].map(([port, service]) => ({ port, service })).sort((a, b) => a.port - b.port),
    software: newSoftware.map(([name, t]) => (t.version ? `${name} ${t.version}` : name)),
  };
}

/** One issuer is written several ways ("DigiCert Inc", "DigiCert, Inc."). */
const issuerKey = (name: string) => name.toLowerCase().replace(/[^a-z0-9]+/g, " ").replace(/( (llc|inc|ltd|limited|corporation|corp|co))+ ?$/, "").trim();

/** The certificate's issuer, when none of the earlier scans' certificates came from it. Several, because a site behind a hosting network can alternate. */
export function newCertificateIssuer(current: ScanEvidence, earlier: ScanEvidence[]): { now: string; before: string } | null {
  const readable = (e: ScanEvidence) => {
    const issuer = certificate(e)?.issuer;
    return issuer && issuer !== "unknown" ? [issuer] : [];
  };
  const [now] = readable(current);
  const before = earlier.flatMap(readable);
  if (!now || before.length === 0 || before.some((b) => issuerKey(b) === issuerKey(now))) return null;
  return { now, before: before[0] };
}

/** Scans of a site, newest first, that its address is compared with. */
const ADDRESS_SCANS = 5;
const networkOf = (ip: string) => ip.split(".").slice(0, 2).join(".");

/**
 * The site's addresses, when it has moved to a network (IPv4 /16) no earlier
 * scan saw. Only for a site that stayed put: every earlier scan must have found
 * it in one same network. Many hosting networks move sites about by design, and
 * for those a new address says nothing.
 */
export function movedAddress(current: ScanEvidence, earlier: ScanEvidence[]): { now: string[]; before: string[] } | null {
  const now = current.ips ?? [];
  const seen = earlier.map((e) => e.ips ?? []).filter((list) => list.length > 0);
  if (now.length === 0 || seen.length < 2) return null;
  const networks = seen.map((list) => new Set(list.map(networkOf)));
  const stayedPut = [...networks[0]].some((n) => networks.every((s) => s.has(n)));
  if (!stayedPut || now.some((ip) => networks.some((s) => s.has(networkOf(ip))))) return null;
  return { now, before: seen[0] };
}

// ---- Loading ----------------------------------------------------------------------

/** Scans read for one view; more than this and the oldest are left out, and the answer says so. */
export const MAX_SCANS = 300;
/** Earlier scans searched for each site's starting point. */
const MAX_BASELINE_SCANS = 100;
/** How many of them per site: in the last one alone, a check may have failed. */
const BASELINES_PER_SITE = 5;
const RESULTS_PER_READ = 50;
const DAY_MS = 86_400_000;

type ScanRow = { id: string; target_url: string; created_at: string };
export type SiteChangesLoad = { ok: true; changes: SiteChange[]; gaps: SiteGap[]; since: string; truncated: boolean } | { ok: false; error: { message: string } };

export async function loadSiteChanges(supabase: SupabaseClient, ownerId: string, days: number, now: Date = new Date()): Promise<SiteChangesLoad> {
  const windowStart = new Date(now.getTime() - days * DAY_MS).toISOString();
  const scansQuery = () => supabase.from("scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed").order("created_at", { ascending: false });

  const inWindow = await scansQuery().gte("created_at", windowStart).limit(MAX_SCANS);
  if (inWindow.error) return { ok: false, error: inWindow.error };
  const recent = (inWindow.data ?? []) as ScanRow[];
  const truncated = recent.length >= MAX_SCANS;
  const since = truncated ? recent[recent.length - 1].created_at : windowStart;

  const [earlier, hosts] = await Promise.all([
    scansQuery().lt("created_at", since).limit(MAX_BASELINE_SCANS),
    readAllRows<{ id: string; hostname: string; first_seen_at: string }>(() => supabase.from("asset_inventory").select("id, hostname, first_seen_at").eq("owner", ownerId).neq("review_state", "rejected").gte("first_seen_at", since)),
  ]);
  if (earlier.error) return { ok: false, error: earlier.error };
  if (!hosts.ok && !isMissingSchemaError(hosts.error)) return { ok: false, error: hosts.error };

  const perSite = new Map<string, number>();
  const baselines = ((earlier.data ?? []) as ScanRow[]).filter((s) => {
    const site = hostOf(s.target_url);
    const seen = perSite.get(site ?? "") ?? 0;
    if (!site || seen >= BASELINES_PER_SITE) return false;
    perSite.set(site, seen + 1);
    return true;
  });
  const scans = [...baselines, ...recent].sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at));
  const evidence = await loadEvidence(supabase, scans.map((s) => s.id));
  if (!evidence.ok) return evidence;

  const built = buildSiteChanges(
    scans.flatMap((s) => {
      const site = hostOf(s.target_url);
      return site ? [{ ...evidence.byScan.get(s.id), site, at: s.created_at }] : [];
    })
  );
  const newHosts: SiteChange[] = (hosts.ok ? hosts.rows : []).map((h) => ({ site: h.hostname.toLowerCase(), at: h.first_seen_at, kind: "host", text: "Hostname seen for the first time" }));
  const inTime = (x: { at: string }) => Date.parse(x.at) >= Date.parse(since);
  return { ok: true, changes: newestFirst([...built.changes.filter(inTime), ...newHosts]), gaps: built.gaps.filter(inTime), since, truncated };
}

/** Each scan's evidence by scan id. */
export async function loadEvidence(supabase: SupabaseClient, scanIds: string[]): Promise<{ ok: true; byScan: Map<string, ScanEvidence> } | { ok: false; error: { message: string } }> {
  const batches = Array.from({ length: Math.ceil(scanIds.length / RESULTS_PER_READ) }, (_, i) => scanIds.slice(i * RESULTS_PER_READ, (i + 1) * RESULTS_PER_READ));
  const byScan = new Map<string, ScanEvidence>();
  for (const { data, error } of await Promise.all(batches.map((ids) => supabase.from("scan_results").select(EVIDENCE_SELECT).in("scan_id", ids)))) {
    if (error) return { ok: false, error };
    for (const r of (data ?? []) as unknown as Array<ScanEvidence & { scan_id: string }>) byScan.set(r.scan_id, r);
  }
  return { ok: true, byScan };
}
