// The estate map (next-10 task 8): every host we know about for an account,
// grouped by domain, with what each one is doing — whether it answers on the
// web (and what it shows), its certificate's expiry, which services are
// exposed, and its open issues. The "whole footprint on one page" view of an
// exposure review.
//
// Built only from data already stored: asset_inventory (hosts seen by
// scans), the latest scans' httpx records (live hosts) and TLS results, and
// the open findings. Absent data is shown as unknown, never as "fine".
import type { SupabaseClient } from "@supabase/supabase-js";
import { inEstate } from "./assetRegister/compare";
import { readsRegister } from "./assetRegister/readSwitch";
import type { AssetStatus, StatusReason } from "./assetRegister/sync";
import { loadHostReview } from "./hostReview";
import { latestScanOfEachSite } from "./latestScans";
import { chunk, readAllRows } from "./pagedRead";
import { loadFindingsView, type FindingRow } from "./findingsView";
import { registrableDomain } from "./scanners/registrableDomain";
import type { HttpProbeRecord } from "./scanners/hostProbe";

/** The newest scans, which also say which subdomains answered. Each site's own newest scan is read as well, however old. */
const SCAN_LOOKBACK = 200;
const SNAPSHOT = "id, target_url, created_at, scan_results(httpx:results->extended->httpx->results, tls:results->tls)";
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
type Severity = (typeof SEVERITIES)[number];

export type EstateHost = {
  host: string;
  kind: "domain" | "subdomain" | "unknown";
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  /** From the newest httpx record; null when no probe has seen it. */
  web: { statusCode: number; title: string | null; webserver: string | null; url: string } | null;
  /** From the newest scan of this host itself; null when it hasn't been scanned directly. */
  certificate: { expiresAt: string; daysLeft: number | null; issuer: string } | null;
  /** Exposed services from open findings, e.g. "3389", "22". */
  exposedPorts: string[];
  openFindings: Record<Severity, number>;
  /** The newest completed scan of this host, for linking to its report. */
  scanId: string | null;
};

export type EstateMap = {
  domains: Array<{ domain: string; hosts: EstateHost[] }>;
  totals: { hosts: number; live: number; certificatesExpiringSoon: number; withCriticalOrHigh: number };
};

type InventoryRow = { hostname: string; kind: string; first_seen_at: string | null; last_seen_at: string | null };
type TlsLike = { status?: string; certificateExpiresAt?: string; issuer?: string } | null;
export type ScanSnapshot = { id: string; target_url: string; created_at: string; httpx: HttpProbeRecord[] | null; tls: TlsLike };

const hostOf = (url: string): string | null => {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
};

const emptyCounts = (): Record<Severity, number> => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
export const EXPIRING_DAYS = 30;

/** Counted from today: the scan's own count is as old as the scan. */
function daysUntil(iso: string, now: Date): number | null {
  const at = Date.parse(iso);
  return Number.isNaN(at) ? null : Math.floor((at - now.getTime()) / 86_400_000);
}

/** Pure. `scans` newest first. */
export function buildEstateMap(inventory: readonly InventoryRow[], scans: readonly ScanSnapshot[], rows: readonly FindingRow[], now: Date = new Date()): EstateMap {
  const hosts = new Map<string, EstateHost>();
  const ensure = (host: string, kind: EstateHost["kind"] = "unknown"): EstateHost => {
    let h = hosts.get(host);
    if (!h) {
      h = { host, kind, firstSeenAt: null, lastSeenAt: null, web: null, certificate: null, exposedPorts: [], openFindings: emptyCounts(), scanId: null };
      hosts.set(host, h);
    }
    return h;
  };

  for (const r of inventory) {
    const h = ensure(r.hostname.toLowerCase(), r.kind === "domain" || r.kind === "subdomain" ? r.kind : "unknown");
    h.firstSeenAt = r.first_seen_at;
    h.lastSeenAt = r.last_seen_at;
  }

  const webSeen = new Set<string>();
  for (const scan of scans) {
    const target = hostOf(scan.target_url);
    if (target) {
      const h = ensure(target);
      if (!h.scanId) {
        h.scanId = scan.id;
        if (scan.tls?.status === "checked" && scan.tls.certificateExpiresAt) {
          h.certificate = { expiresAt: scan.tls.certificateExpiresAt, daysLeft: daysUntil(scan.tls.certificateExpiresAt, now), issuer: scan.tls.issuer ?? "" };
        }
      }
    }
    for (const rec of scan.httpx ?? []) {
      const host = (rec.host || hostOf(rec.url) || "").toLowerCase();
      if (!host || webSeen.has(host)) continue;
      webSeen.add(host);
      ensure(host).web = { statusCode: rec.statusCode, title: rec.title, webserver: rec.webserver, url: rec.url };
    }
  }

  for (const r of rows) {
    if (r.triage?.state === "false_positive") continue;
    const h = ensure(r.host.toLowerCase());
    if (SEVERITIES.includes(r.severity as Severity)) h.openFindings[r.severity as Severity]++;
    const port = r.checkId.match(/^network-exposure\.open-port:(\d+)/)?.[1];
    if (port && !h.exposedPorts.includes(port)) h.exposedPorts.push(port);
  }

  const byDomain = new Map<string, EstateHost[]>();
  for (const h of hosts.values()) {
    h.exposedPorts.sort((a, b) => Number(a) - Number(b));
    const domain = registrableDomain(h.host) ?? h.host;
    byDomain.set(domain, [...(byDomain.get(domain) ?? []), h]);
  }
  const domains = [...byDomain]
    .map(([domain, list]) => ({ domain, hosts: list.sort((a, b) => (a.host === domain ? -1 : b.host === domain ? 1 : a.host.localeCompare(b.host))) }))
    .sort((a, b) => a.domain.localeCompare(b.domain));
  const all = [...hosts.values()];
  return {
    domains,
    totals: {
      hosts: all.length,
      live: all.filter((h) => h.web && h.web.statusCode < 500).length,
      certificatesExpiringSoon: all.filter((h) => h.certificate?.daysLeft !== null && h.certificate?.daysLeft !== undefined && h.certificate.daysLeft <= EXPIRING_DAYS).length,
      withCriticalOrHigh: all.filter((h) => h.openFindings.critical + h.openFindings.high > 0).length,
    },
  };
}

type HostList = { data: InventoryRow[]; error: null } | { data: null; error: { message: string } };

/**
 * The account's hosts from the asset register (docs/ASSET-REGISTER.md 6.6).
 * A host the customer said isn't theirs stays out even if the register missed
 * the decision, so an unreadable decision is a failure, not a longer list.
 */
async function hostsFromRegister(supabaseAdmin: SupabaseClient, ownerId: string): Promise<HostList> {
  type Row = { id: string; asset_key: string; status: AssetStatus; status_reason: StatusReason | null; first_seen_at: string | null; last_seen_at: string | null };
  const [read, review] = await Promise.all([
    readAllRows<Row>(() => supabaseAdmin.from("assets").select("id, asset_key, status, status_reason, first_seen_at, last_seen_at").eq("owner", ownerId).eq("kind", "web_host")),
    loadHostReview(supabaseAdmin, ownerId),
  ]);
  if (!read.ok) return { data: null, error: read.error };
  if (!review) return { data: null, error: { message: "Could not read which hosts are yours" } };
  const rows = read.rows.filter((r) => inEstate({ kind: "web_host", status: r.status, statusReason: r.status_reason }) && !review.isRejected(r.asset_key));
  return { data: rows.map((r) => ({ hostname: r.asset_key, kind: "subdomain", first_seen_at: r.first_seen_at, last_seen_at: r.last_seen_at })), error: null };
}

async function hostsFromInventory(supabaseAdmin: SupabaseClient, ownerId: string): Promise<HostList> {
  const read = await readAllRows<InventoryRow & { id: string }>(() => supabaseAdmin.from("asset_inventory").select("id, hostname, kind, first_seen_at, last_seen_at").eq("owner", ownerId).neq("review_state", "rejected"));
  return read.ok ? { data: read.rows, error: null } : { data: null, error: read.error };
}

export async function loadEstateMap(supabaseAdmin: SupabaseClient, ownerId: string): Promise<{ ok: true; map: EstateMap } | { ok: false; error: string }> {
  const fromRegister = readsRegister("estate_map");
  const [inventory, scans, newest, view] = await Promise.all([
    fromRegister ? hostsFromRegister(supabaseAdmin, ownerId) : hostsFromInventory(supabaseAdmin, ownerId),
    supabaseAdmin
      .from("scans")
      .select(SNAPSHOT)
      .eq("owner", ownerId)
      .eq("status", "completed")
      .order("created_at", { ascending: false })
      .limit(SCAN_LOOKBACK),
    latestScanOfEachSite(supabaseAdmin, ownerId),
    loadFindingsView(supabaseAdmin, ownerId),
  ]);
  if (inventory.error) return { ok: false, error: inventory.error.message };
  if (scans.error) return { ok: false, error: scans.error.message };
  if (!newest.ok) return { ok: false, error: newest.error.message };
  if (!view.ok) return { ok: false, error: view.error };
  type SnapshotRow = { id: string; target_url: string; created_at: string; scan_results: unknown };
  const read = (scans.data ?? []) as SnapshotRow[];
  const have = new Set(read.map((s) => s.id));
  const older: SnapshotRow[] = [];
  for (const ids of chunk([...newest.byHost.values()].map((s) => s.id).filter((id) => !have.has(id)))) {
    const { data, error } = await supabaseAdmin.from("scans").select(SNAPSHOT).eq("owner", ownerId).in("id", ids);
    if (error) return { ok: false, error: error.message };
    older.push(...((data ?? []) as SnapshotRow[]));
  }
  older.sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
  const snapshots: ScanSnapshot[] = [...read, ...older].map((s) => {
    const r = (Array.isArray(s.scan_results) ? s.scan_results[0] : s.scan_results) as { httpx?: unknown; tls?: unknown } | null;
    return { id: s.id, target_url: s.target_url, created_at: s.created_at, httpx: Array.isArray(r?.httpx) ? (r?.httpx as HttpProbeRecord[]) : null, tls: (r?.tls as TlsLike) ?? null };
  });
  let hosts = (inventory.data ?? []) as InventoryRow[];
  if (fromRegister) {
    // The register doesn't say which hosts are scanned in their own right. The scans do.
    const scanned = new Set(snapshots.map((s) => hostOf(s.target_url)));
    hosts = hosts.map((h) => (scanned.has(h.hostname) ? { ...h, kind: "domain" } : h));
  }
  return { ok: true, map: buildEstateMap(hosts, snapshots, view.data.rows) };
}
