// Which of a customer's systems probably sit on one server, or use one
// certificate, around the systems in a penetration test. A break-in on one of
// those can reach the others, so it matters which were left out.
//
// Worked out from scans already kept, so it needs no table and sends nothing to
// anyone. Rules:
//   - Only systems this account has scanned are ever named, and only when they
//     share something with a system being tested.
//   - A content network (Cloudflare and the like) gives one address to thousands
//     of unrelated sites, so an address or certificate there is never a link.
//   - A system we hold no address for is listed as unknown, never as sharing
//     nothing.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { scopeHostFromUrl } from "./exploitability/scope/scopeGuard";
import { readAllRows } from "./pagedRead";
import { loadEvidence, type ScanEvidence } from "./siteChanges";

/** in: being tested. left_out: the customer said not to. taken_out: tested until part-way. outside: not part of this test. */
export type MapPlace = "in" | "left_out" | "taken_out" | "outside";
export type MapSystem = { host: string; place: MapPlace };
export type SharedGroup = {
  /** Addresses they all answer on. Empty when only the certificate is shared. */
  addresses: string[];
  certificate: boolean;
  /** We couldn't tell whether one of them is behind a content network, so this may not be one server. */
  unsure: boolean;
  systems: MapSystem[];
};
export type SystemMap = {
  groups: SharedGroup[];
  /** Systems being tested that share nothing we can see. */
  alone: string[];
  /** Systems being tested whose real server is hidden behind a content network. */
  behind: Array<{ host: string; network: string }>;
  /** Systems being tested that we hold no recent address for. */
  unknown: string[];
  /** More systems were scanned than one map reads, so a link may be missing. */
  truncated: boolean;
};
export type ScopeSystem = { host: string; included: boolean; taken_out_at?: string | null };
/** One system's scans, newest first. */
export type SystemScans = { host: string; scans: ScanEvidence[] };

const NETWORKS = new Set(["CDN", "WAF", "Hosting"]);
const PLACES: readonly MapPlace[] = ["left_out", "taken_out", "in", "outside"];

/** The content network a site is behind, null for none, undefined when no scan could tell. */
function networkOf(scans: readonly ScanEvidence[]): string | null | undefined {
  const read = scans.map((s) => s.fingerprint).find((f) => f?.status === "checked");
  if (read?.status !== "checked") return undefined;
  return read.technologies.find((t) => NETWORKS.has(t.category) || t.name === "Shopify")?.name ?? null;
}

const addressesOf = (scans: readonly ScanEvidence[]): string[] => scans.find((s) => s.ips?.length)?.ips ?? [];

function certificateOf(scans: readonly ScanEvidence[]): string | null {
  for (const { tls } of scans) if (tls?.status === "checked" && "certFingerprint" in tls && tls.certFingerprint) return tls.certFingerprint;
  return null;
}

export function buildSystemMap(scope: readonly ScopeSystem[], scanned: readonly SystemScans[], truncated = false): SystemMap {
  const places = new Map<string, MapPlace>(scope.map((s) => [s.host, s.included ? "in" : s.taken_out_at ? "taken_out" : "left_out"]));
  const placeOf = (host: string): MapPlace => places.get(host) ?? "outside";
  const tested = scope.filter((s) => s.included).map((s) => s.host).sort();
  const facts = new Map(scanned.map((s) => [s.host, { network: networkOf(s.scans), addresses: addressesOf(s.scans), certificate: certificateOf(s.scans) }]));

  const sharing = new Map<string, Set<string>>();
  for (const [host, f] of facts) {
    if (f.network) continue;
    for (const key of [...f.addresses.map((a) => `address ${a}`), ...(f.certificate ? [`certificate ${f.certificate}`] : [])]) sharing.set(key, (sharing.get(key) ?? new Set<string>()).add(host));
  }

  // The same systems can share several things: one group says it all.
  const groups = new Map<string, SharedGroup>();
  for (const [key, hosts] of sharing) {
    if (hosts.size < 2 || ![...hosts].some((h) => placeOf(h) === "in")) continue;
    const systems = [...hosts].map((host) => ({ host, place: placeOf(host) })).sort((a, b) => PLACES.indexOf(a.place) - PLACES.indexOf(b.place) || a.host.localeCompare(b.host));
    const id = systems.map((s) => s.host).join(" ");
    const group = groups.get(id) ?? { addresses: [], certificate: false, unsure: systems.some((s) => facts.get(s.host)?.network === undefined), systems };
    if (key.startsWith("address ")) group.addresses.push(key.slice("address ".length));
    else group.certificate = true;
    groups.set(id, group);
  }
  // What was left out of the test matters most.
  const worst = (g: SharedGroup) => (g.systems.some((s) => s.place === "left_out" || s.place === "taken_out") ? 0 : g.systems.some((s) => s.place === "outside") ? 1 : 2);
  const ordered = [...groups.values()].map((g) => ({ ...g, addresses: g.addresses.sort() })).sort((a, b) => worst(a) - worst(b) || b.systems.length - a.systems.length || a.systems[0].host.localeCompare(b.systems[0].host));

  const linked = new Set(ordered.flatMap((g) => g.systems.map((s) => s.host)));
  const map: SystemMap = { groups: ordered, alone: [], behind: [], unknown: [], truncated };
  for (const host of tested) {
    const f = facts.get(host);
    if (f?.network) map.behind.push({ host, network: f.network });
    else if (linked.has(host)) continue;
    else if (!f || f.addresses.length === 0) map.unknown.push(host);
    else map.alone.push(host);
  }
  return map;
}

// ---- Loading ----------------------------------------------------------------------

/** Older than this and a site may well have moved. */
const RECENT_DAYS = 180;
/** In the last scan alone, a check may have failed. */
const SCANS_PER_SYSTEM = 2;
export const MAX_MAPPED = 200;

type ScanRow = { id: string; target_url: string; created_at: string };

export async function loadSystemMap(admin: SupabaseClient, engagement: { id: string; owner: string }, now: Date = new Date()): Promise<Loaded<SystemMap>> {
  const since = new Date(now.getTime() - RECENT_DAYS * 86_400_000).toISOString();
  const [scope, scans] = await Promise.all([
    admin.from("engagement_scope_hosts").select("host, included, taken_out_at").eq("engagement_id", engagement.id).is("removed_at", null),
    readAllRows<ScanRow>(() => admin.from("scans").select("id, target_url, created_at").eq("owner", engagement.owner).eq("status", "completed").gte("created_at", since)),
  ]);
  if (scope.error) return { ok: false, error: scope.error };
  if (!scans.ok) return { ok: false, error: scans.error };
  const rows = (scope.data ?? []) as ScopeSystem[];

  const perHost = new Map<string, string[]>();
  for (const s of [...scans.rows].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))) {
    const host = scopeHostFromUrl(s.target_url);
    if (!host) continue;
    const ids = perHost.get(host) ?? [];
    if (ids.length < SCANS_PER_SYSTEM) perHost.set(host, [...ids, s.id]);
  }
  // The test's own systems first, then the most recently scanned.
  const listed = new Set(rows.map((r) => r.host));
  const hosts = [...perHost.keys()].sort((a, b) => Number(listed.has(b)) - Number(listed.has(a)));
  const mapped = hosts.slice(0, Math.max(MAX_MAPPED, listed.size));

  const evidence = await loadEvidence(admin, mapped.flatMap((h) => perHost.get(h)!));
  if (!evidence.ok) return evidence;
  const scanned = mapped.map((host) => ({ host, scans: perHost.get(host)!.flatMap((id) => evidence.byScan.get(id) ?? []) }));
  return { ok: true, data: buildSystemMap(rows, scanned, hosts.length > mapped.length) };
}
