// Source rows -> register observations (docs/ASSET-REGISTER.md §4.6, §7).
// Pure: the hooks and the reconcile job read the rows, these turn them into
// what planAssetSync() takes, so both paths describe a source the same way.
import { CRITICALITIES, ENVIRONMENTS, type Criticality, type Environment } from "../targetCriticality";
import { kitItemName } from "../kitWatch/evaluate";
import { deviceAssetKey, kitAssetKey, webHostKey } from "./keys";
import type { SourceObservation } from "./sync";

export type MonitoredTargetRow = { id: string; target_url: string; criticality?: unknown; environment?: unknown };
export type InventoryRow = { id: string; hostname: string; last_seen_at: string | null; first_seen_at?: string | null };
export type DeviceRow = { id: string; name: string; last_seen_at: string | null; revoked_at: string | null };
export type KitRow = { id: string; label: string | null; model: string | null; catalogue_id: string | null; other_name: string | null };

const asCriticality = (v: unknown): Criticality => ((CRITICALITIES as readonly unknown[]).includes(v) ? (v as Criticality) : "normal");
const asEnvironment = (v: unknown): Environment | null => ((ENVIRONMENTS as readonly unknown[]).includes(v) ? (v as Environment) : null);

/** A monitored site is a customer declaration, not a sighting: seenAt is null. */
export function observeMonitoredTarget(row: MonitoredTargetRow): SourceObservation | null {
  const key = webHostKey(row.target_url);
  if (!key) return null;
  return {
    kind: "web_host",
    assetKey: key,
    label: key,
    source: "monitored_target",
    sourceId: row.id,
    discoveredVia: "customer",
    seenAt: null,
    context: { criticality: asCriticality(row.criticality), environment: asEnvironment(row.environment) },
  };
}

/**
 * An asset_inventory host. `source` is scan_inventory for a scan's own
 * subdomain list (or the back-fill, which never knew how a host was found)
 * and easm for the EASM step, with how it was discovered.
 */
export function observeInventoryHost(
  row: InventoryRow,
  source: "scan_inventory" | "easm" = "scan_inventory",
  discoveredVia: string | null = null,
  reachedAt: string | null = null
): SourceObservation | null {
  const key = webHostKey(row.hostname);
  if (!key) return null;
  return {
    kind: "web_host",
    assetKey: key,
    label: key,
    source,
    sourceId: row.id,
    discoveredVia,
    seenAt: row.last_seen_at,
    ...(row.first_seen_at ? { firstSeenAt: row.first_seen_at } : {}),
    ...(reachedAt ? { reachedAt } : {}),
  };
}

export function observeDevice(row: DeviceRow): SourceObservation {
  return {
    kind: "device",
    assetKey: deviceAssetKey(row.id),
    label: row.name || "Unnamed device",
    source: "agent_device",
    sourceId: row.id,
    discoveredVia: "agent",
    seenAt: row.last_seen_at,
    revokedAt: row.revoked_at,
  };
}

/** Kit is declared: its label is the customer's label, else the model, else the catalogue or free-text name. */
export function kitLabel(row: KitRow): string {
  return row.label || row.model || kitItemName(row);
}

export function observeKitItem(row: KitRow): SourceObservation {
  return {
    kind: "kit_item",
    assetKey: kitAssetKey(row.id),
    label: kitLabel(row),
    source: "kit_item",
    sourceId: row.id,
    discoveredVia: "customer",
    seenAt: null,
  };
}

export const compact = <T>(values: Array<T | null>): T[] => values.filter((v): v is T => v !== null);
