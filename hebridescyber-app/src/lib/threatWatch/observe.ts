// Loads one account's observations for the engine (docs/THREAT-WATCH.md
// §5.1, §11: once per job, every published threat evaluated against them in
// memory). Each source is read on its own: one that fails marks the assets
// it would have reported Couldn't check, and the others carry on.
//
// mergeObservations() is the pure half: what this run saw, plus every asset
// stored from earlier runs that it didn't see, with the right health.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { EVIDENCE_STATUSES, loadScanEvidence, scansWithEvidence } from "../scanEvidence";
import { latestScanPerHost, SCAN_LOOKBACK_DAYS, type ScanCandidate } from "../emergingThreats";
import type { OwnerContext } from "../emergingThreatAlerts";
import type { KitItem } from "../kitWatch/evaluate";
import { DEVICE_AGENT_TIER } from "../deviceAgent/access";
import { KIT_WATCH_TIER } from "../kitWatch/tier";
import { planIncludes, type PlanTier } from "../planAccess";
import { DAY_MS, observeDevice, observeHost, observeKitItem, unobservedAsset, type DeviceRow, type HostScanRow, type ObservedAsset, type StoredScanResults } from "./assets";
import type { AssetKind } from "./reasons";

/** Scans read per account (E-68's limit). */
const MAX_SCANS = 200;
const MAX_KIT_ITEMS = 200;
const MAX_DEVICES = 500;

export type SourceRead<T> = { ok: true; value: T } | { ok: false; note: string };

export type OwnerSources = {
  web: SourceRead<HostScanRow[]>;
  /** null: this account's plan doesn't include the source. */
  kit: SourceRead<Array<KitItem & { updated_at?: string | null }>> | null;
  devices: SourceRead<Array<{ device: DeviceRow; inventory: { inventory: unknown; received_at: string } | null }>> | null;
};

export type StoredAsset = { id: string; kind: AssetKind; asset_key: string; label: string; facts: unknown; facts_hash: string; last_seen_at: string | null };

/**
 * Device and kit sources follow their own features' gates (§14: device
 * collectors follow DEVICE_AGENT_TIER; Kit Watch follows KIT_WATCH_TIER), so
 * a packaging decision there moves Threat Watch with it. Active plans only,
 * admins exempt, as planGate().
 */
export function sourceAllowed(owner: Pick<OwnerContext, "isAdmin" | "status" | "plan">, tier: PlanTier): boolean {
  return owner.isAdmin || (owner.status === "active" && planIncludes(owner.plan, tier));
}

/** Each website's latest scan with evidence, within the look-back. Throws when it can't be read. */
export async function latestHostScans(supabase: SupabaseClient, ownerId: string, now: Date): Promise<Map<string, ScanCandidate>> {
  const since = new Date(now.getTime() - SCAN_LOOKBACK_DAYS * DAY_MS).toISOString();
  const { data: scans, error } = await supabase
    .from("scans")
    .select("id, target_url, created_at, status")
    .eq("owner", ownerId)
    .in("status", EVIDENCE_STATUSES)
    .gte("created_at", since)
    .order("created_at", { ascending: false })
    .limit(MAX_SCANS);
  if (error) throw new Error(`Could not read scans: ${error.message}`);
  return latestScanPerHost(await scansWithEvidence(supabase, (scans ?? []) as Array<ScanCandidate & { status: string }>));
}

async function readWeb(supabase: SupabaseClient, ownerId: string, now: Date): Promise<SourceRead<HostScanRow[]>> {
  let latest: Map<string, ScanCandidate>;
  let byScan: Map<string, StoredScanResults>;
  try {
    latest = await latestHostScans(supabase, ownerId, now);
  } catch {
    return { ok: false, note: "we couldn't read this account's scans" };
  }
  try {
    if (latest.size === 0) return { ok: true, value: [] };
    const ids = [...latest.values()].map((s) => s.id);
    byScan = await loadScanEvidence<StoredScanResults>(supabase, ids);
  } catch {
    return { ok: false, note: "we couldn't read this account's scan results" };
  }
  const out: HostScanRow[] = [];
  for (const [host, scan] of latest) {
    const results = byScan.get(scan.id);
    if (results) out.push({ host, scanId: scan.id, scannedAt: scan.created_at, results });
  }
  return { ok: true, value: out };
}

async function readKit(supabase: SupabaseClient, ownerId: string): Promise<SourceRead<Array<KitItem & { updated_at?: string | null }>>> {
  const { data, error } = await supabase.from("kit_items").select("id, owner, catalogue_id, other_name, label, model, version, updated_at").eq("owner", ownerId).limit(MAX_KIT_ITEMS);
  if (error) return isMissingSchemaError(error) ? { ok: true, value: [] } : { ok: false, note: "we couldn't read your Kit Watch list" };
  return { ok: true, value: (data ?? []) as Array<KitItem & { updated_at?: string | null }> };
}

async function readDevices(supabase: SupabaseClient, ownerId: string): Promise<OwnerSources["devices"]> {
  const { data, error } = await supabase.from("agent_devices").select("id, name, hostname, last_seen_at, revoked_at").eq("owner", ownerId).is("revoked_at", null).limit(MAX_DEVICES);
  if (error) return isMissingSchemaError(error) ? { ok: true, value: [] } : { ok: false, note: "we couldn't read this account's devices" };
  const out: Array<{ device: DeviceRow; inventory: { inventory: unknown; received_at: string } | null }> = [];
  for (const device of (data ?? []) as DeviceRow[]) {
    if (!device.last_seen_at) continue;
    const { data: inv, error: invError } = await supabase.from("agent_inventories").select("inventory, received_at").eq("device_id", device.id).order("received_at", { ascending: false }).limit(1).maybeSingle();
    if (invError) return { ok: false, note: "we couldn't read the device agents' reports" };
    out.push({ device, inventory: (inv as { inventory: unknown; received_at: string } | null) ?? null });
  }
  return { ok: true, value: out };
}

export async function readOwnerSources(supabase: SupabaseClient, owner: OwnerContext, now: Date): Promise<OwnerSources> {
  const [web, kit, devices] = await Promise.all([
    readWeb(supabase, owner.ownerId, now),
    sourceAllowed(owner, KIT_WATCH_TIER) ? readKit(supabase, owner.ownerId) : null,
    sourceAllowed(owner, DEVICE_AGENT_TIER) ? readDevices(supabase, owner.ownerId) : null,
  ]);
  return { web, kit, devices };
}

const hostOfServiceKey = (key: string) => key.replace(/:\d+\/[a-z]+$/, "");

export type MergedObservations = {
  assets: ObservedAsset[];
  /** Stored assets whose source says they are gone (a deleted kit item, a removed device). */
  removed: StoredAsset[];
};

/**
 * This run's observations plus the stored assets it didn't see:
 *   - a source that failed: its stored assets are Couldn't check (error)
 *   - a website not scanned within the look-back, or its services: stale
 *   - a port the latest service scan found closed: observed with no service (Not seen),
 *     unless it found no open port at all, which can't close anything
 *   - a service whose latest scan ran no service detection: left alone
 *   - a kit item or device that no longer exists: removed (its records go with it)
 *   - a source this plan doesn't include: left alone
 */
export function mergeObservations(sources: OwnerSources, stored: StoredAsset[], now: Date): MergedObservations {
  const assets: ObservedAsset[] = [];
  const removed: StoredAsset[] = [];
  const seen = new Set<string>();
  const add = (a: ObservedAsset) => {
    const k = `${a.kind}|${a.key}`;
    if (seen.has(k)) return;
    seen.add(k);
    assets.push(a);
  };

  const scannedHosts = new Set<string>();
  const serviceScannedHosts = new Set<string>();
  const serviceFailedHosts = new Set<string>();
  const noPortHosts = new Set<string>();
  if (sources.web.ok) {
    for (const row of sources.web.value) {
      scannedHosts.add(row.host);
      const obs = observeHost(row);
      if (row.results?.extended?.nmap?.status === "completed") serviceScannedHosts.add(row.host);
      for (const h of obs.serviceScanFailed) serviceFailedHosts.add(h);
      if (obs.noOpenPorts) noPortHosts.add(row.host);
      obs.assets.forEach(add);
    }
  }
  if (sources.kit?.ok) sources.kit.value.forEach((item) => add(observeKitItem(item)));
  const liveDevices = new Set<string>();
  if (sources.devices?.ok) {
    for (const { device, inventory } of sources.devices.value) {
      liveDevices.add(`device:${device.id}`);
      const a = observeDevice(device, inventory, now);
      if (a) add(a);
    }
  }

  for (const s of stored) {
    if (seen.has(`${s.kind}|${s.asset_key}`)) continue;
    switch (s.kind) {
      case "web_host":
        if (!sources.web.ok) add(unobservedAsset(s, sources.web.note, "error"));
        else add(unobservedAsset(s, `we haven't scanned ${s.asset_key} in the last ${SCAN_LOOKBACK_DAYS} days`));
        break;
      case "service": {
        const host = hostOfServiceKey(s.asset_key);
        if (!sources.web.ok) add(unobservedAsset(s, sources.web.note, "error"));
        else if (serviceFailedHosts.has(host)) add(unobservedAsset(s, `the last service scan of ${host} failed`, "error"));
        else if (serviceScannedHosts.has(host)) add({ kind: "service", key: s.asset_key, label: s.label, health: { state: "ok" }, observedAt: null, facts: {}, ...(noPortHosts.has(host) ? { inconclusive: `the last service scan of ${host} found no open ports at all` } : {}) });
        else if (!scannedHosts.has(host)) add(unobservedAsset(s, `we haven't scanned ${host} in the last ${SCAN_LOOKBACK_DAYS} days`));
        break;
      }
      case "kit_item":
        if (sources.kit === null) break;
        if (!sources.kit.ok) add(unobservedAsset(s, sources.kit.note, "error"));
        else removed.push(s);
        break;
      case "device":
        if (sources.devices === null) break;
        if (!sources.devices.ok) add(unobservedAsset(s, sources.devices.note, "error"));
        else if (!liveDevices.has(s.asset_key)) removed.push(s);
        // A live device that observeDevice() skipped has never reported: nothing to say.
        break;
    }
  }
  return { assets, removed };
}
