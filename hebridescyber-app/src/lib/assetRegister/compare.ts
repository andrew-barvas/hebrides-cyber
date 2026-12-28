// Compares the asset register with the two older lists it replaces, Threat
// Watch's and the estate map's (docs/ASSET-REGISTER.md 6.6). Pure. Every
// difference carries a reason. A reason we expect (a site never scanned, a
// plan without devices) is explained; the rest mean the lists have drifted,
// and nothing older is retired until 30 days pass without one.
import { assetRef, webHostKey, type AssetKind } from "./keys";
import type { ExistingAsset } from "./sync";

const EXPLAINED = ["retired", "gone", "not_linked_yet", "not_covered", "not_scanned", "never_reported", "too_new", "not_a_hostname"] as const;
type Unexplained = "not_in_register" | "wrong_link" | "not_in_threat_watch" | "not_in_inventory" | "rejected_still_listed";
export type DifferenceReason = (typeof EXPLAINED)[number] | Unexplained;
export type Difference = { ref: string; reason: DifferenceReason };
export type ListComparison = { compared: number; explained: Difference[]; unexplained: Difference[] };

export type ThreatRow = { kind: AssetKind; asset_key: string; register_asset_id: string | null };
export type InventoryHost = { hostname: string; review_state: "candidate" | "accepted" | "rejected" };

const DAY_MS = 24 * 60 * 60 * 1000;
const isExplained = (r: DifferenceReason) => (EXPLAINED as readonly string[]).includes(r);

function collect(compared: number, differences: Difference[]): ListComparison {
  return { compared, explained: differences.filter((d) => isExplained(d.reason)), unexplained: differences.filter((d) => !isExplained(d.reason)) };
}

/** A register website the estate map shows: not retired, and something still lists it. */
export const inEstate = (a: { kind: AssetKind; status: string; statusReason: string | null }): boolean => a.kind === "web_host" && a.status !== "retired" && a.statusReason !== "source_removed";

/** The register asset a Threat Watch row is about: a service's is its website's. */
const registerRefOf = (kind: AssetKind, key: string) => (kind === "service" ? assetRef("web_host", key.replace(/:\d+\/[a-z]+$/, "")) : assetRef(kind, key));

export function compareThreatWatch(input: {
  register: readonly ExistingAsset[];
  threat: readonly ThreatRow[];
  /** Each website's latest scan that Threat Watch would read. */
  scannedAt: ReadonlyMap<string, string>;
  /** What this account's plan has Threat Watch read. */
  covered: { web: boolean; kit: boolean; devices: boolean };
  now: Date;
}): ListComparison {
  const byRef = new Map(input.register.map((a) => [assetRef(a.kind, a.assetKey), a]));
  const watched = new Set(input.threat.map((t) => assetRef(t.kind, t.asset_key)));
  const differences: Difference[] = [];

  for (const t of input.threat) {
    const ref = assetRef(t.kind, t.asset_key);
    const a = byRef.get(registerRefOf(t.kind, t.asset_key));
    if (!a) differences.push({ ref, reason: "not_in_register" });
    else if (t.register_asset_id && t.register_asset_id !== a.id) differences.push({ ref, reason: "wrong_link" });
    else if (!t.register_asset_id) differences.push({ ref, reason: "not_linked_yet" });
    else if (a.status === "retired") differences.push({ ref, reason: "retired" });
  }

  // Threat Watch runs hourly, so anything newer than a day may not have been read yet.
  const isNew = (iso: string | undefined) => iso !== undefined && input.now.getTime() - Date.parse(iso) < DAY_MS;
  const whyMissing = (a: ExistingAsset): DifferenceReason => {
    if (a.status === "retired") return "retired";
    if (a.statusReason === "source_removed") return "gone";
    if (!(a.kind === "web_host" ? input.covered.web : a.kind === "device" ? input.covered.devices : input.covered.kit)) return "not_covered";
    if (a.kind === "web_host") {
      const scanned = input.scannedAt.get(a.assetKey);
      if (!scanned) return "not_scanned";
      return isNew(scanned) ? "too_new" : "not_in_threat_watch";
    }
    if (a.kind === "device" && !a.lastSeenAt) return "never_reported";
    return a.sources.some((s) => isNew(s.firstLinkedAt)) ? "too_new" : "not_in_threat_watch";
  };
  let missing = 0;
  for (const [ref, a] of byRef) {
    if (a.kind === "service" || watched.has(ref)) continue;
    missing++;
    differences.push({ ref, reason: whyMissing(a) });
  }
  return collect(watched.size + missing, differences);
}

export function compareEstateMap(register: readonly ExistingAsset[], inventory: readonly InventoryHost[]): ListComparison {
  const hosts = new Map(register.filter((a) => a.kind === "web_host").map((a) => [a.assetKey, a]));
  const listed = new Set<string>();
  const rejected = new Set<string>();
  const differences: Difference[] = [];
  for (const row of inventory) {
    const key = webHostKey(row.hostname);
    if (!key) differences.push({ ref: `web_host|${row.hostname}`, reason: "not_a_hostname" });
    else (row.review_state === "rejected" ? rejected : listed).add(key);
  }
  for (const key of listed) {
    const a = hosts.get(key);
    if (!a || !inEstate(a)) differences.push({ ref: assetRef("web_host", key), reason: a?.status === "retired" ? "retired" : "not_in_register" });
  }
  let missing = 0;
  for (const [key, a] of hosts) {
    if (!inEstate(a) || listed.has(key)) continue;
    missing++;
    const found = a.sources.some((s) => !s.removedAt && s.source !== "monitored_target");
    differences.push({ ref: assetRef("web_host", key), reason: rejected.has(key) ? "rejected_still_listed" : found ? "not_in_inventory" : "not_scanned" });
  }
  return collect(listed.size + missing, differences);
}

export type CheckDay = { day: string; owner: string; ok: boolean; unexplained: number };

/** Days checked in full with no unexplained difference in any account, since the last day that had one. */
export function cleanDays(rows: readonly CheckDay[]): number {
  const days = new Map<string, { ok: boolean; clean: boolean }>();
  for (const r of rows) {
    const d = days.get(r.day) ?? { ok: true, clean: true };
    days.set(r.day, { ok: d.ok && r.ok, clean: d.clean && r.unexplained === 0 });
  }
  let n = 0;
  for (const [, d] of [...days].sort(([a], [b]) => (a < b ? 1 : -1))) {
    if (!d.clean) break;
    if (d.ok) n++;
  }
  return n;
}
