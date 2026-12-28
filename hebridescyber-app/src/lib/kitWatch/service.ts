// Kit Watch: what /api/kit-watch reads and writes, kept out of the route so
// it can be tested with a fake Supabase client.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { objectCveIndexStore } from "../cveIndexObjects";
import { cveIndexObjectStore } from "../objectStore";
import { alertSteps, kitEvidenceSentence, type AlertItem } from "../emergingThreatAlerts";
import { loadKev, type KevIndex } from "../scanners/threatIntel";
import { catalogueEntry, KIT_CATEGORY_LABELS, type KitCategory } from "./catalogue";
import { kitItemName, kitProductName } from "./evaluate";
import { KIT_ITEM_COLUMNS, evaluatorFor, recordSeenKitAlerts, saveKitEvaluation, type KitDeps, type KitItemRow } from "./job";
import { alertState, daysOpen, daysToPatch, summariseKitWatch, type KitAlertRow, type KitAlertState, type KitWatchEvidence } from "./patchEvidence";

export const KIT_ALERT_COLUMNS =
  "id, kit_item_id, cve_id, confidence, product, detected_version, kev_date_added, matched_at, notified_at, patched_on, resolution_note, resolved_at, cleared_at";

export const NOT_ENABLED = "Kit Watch isn't enabled on this server yet (database migration 088 pending).";

/** The deps a request needs to check an item now. The KEV feed is cached in-process. */
export async function requestDeps(supabase: SupabaseClient, now: Date = new Date()): Promise<KitDeps> {
  return {
    kev: await loadKev(now.getTime()),
    openIndexStore: async () => objectCveIndexStore(await cveIndexObjectStore(supabase)),
    now,
  };
}

/**
 * Checks one item and saves the outcome, as if the job had run. Anything the
 * customer is about to see on screen is recorded as already notified. Returns
 * the item as stored afterwards; a failure leaves it "pending" for the job.
 */
export async function checkItemNow(supabase: SupabaseClient, item: KitItemRow, deps: KitDeps): Promise<{ item: KitItemRow; error: string | null }> {
  if (!deps.kev) return { item, error: "KEV feed unavailable" };
  const evaluate = await evaluatorFor(deps);
  const ev = await evaluate(item);
  const saveError = await saveKitEvaluation(supabase, item, ev, deps.now);
  if (saveError) return { item, error: saveError };
  const seenError = await recordSeenKitAlerts(supabase, item, ev, deps.now);
  const updated: KitItemRow = {
    ...item,
    check_status: ev.status,
    check_note: ev.note,
    checked_at: deps.now.toISOString(),
    eol: ev.eol === undefined ? item.eol : ev.eol,
    eol_notified_at: ev.eol?.state === "unsupported" ? item.eol_notified_at ?? deps.now.toISOString() : item.eol_notified_at,
  };
  return { item: updated, error: seenError };
}

// ---- The owner's view --------------------------------------------------------------------

export type ClientKitAlert = {
  id: string;
  cveId: string;
  confidence: "affected" | "possibly_affected";
  vulnerabilityName: string | null;
  ransomware: boolean;
  kevDateAdded: string | null;
  matchedAt: string;
  detectedVersion: string | null;
  state: KitAlertState;
  daysOpen: number;
  daysToPatch: number | null;
  patchedOn: string | null;
  note: string | null;
  clearedAt: string | null;
  why: string;
  steps: string[];
};

export type ClientKitItem = {
  id: string;
  name: string;
  product: string;
  catalogueId: string | null;
  category: KitCategory | "other";
  categoryLabel: string;
  otherName: string | null;
  label: string | null;
  model: string | null;
  version: string | null;
  quantity: number;
  notes: string | null;
  createdAt: string;
  versionUpdatedAt: string | null;
  checkStatus: string;
  checkNote: string | null;
  checkedAt: string | null;
  eol: KitItemRow["eol"];
  alerts: ClientKitAlert[];
};

export type DeviceGroup = {
  os: string;
  count: number;
  /** null when the KEV list couldn't be read this time. */
  kevCves: string[] | null;
  osEol: { cycle: string; state: string; eolDate: string | null } | null;
  failing: number;
  neverReported: number;
  /** Reported, but their vulnerability check hasn't run, didn't finish or covered none of their software. */
  unchecked: number;
};

export type KitView = {
  enabled: boolean;
  items: ClientKitItem[];
  devices: { total: number; groups: DeviceGroup[] };
  evidence: KitWatchEvidence;
  kevAvailable: boolean;
};

/** Ledger confidence → the reason the alert copy needs (the ledger doesn't store reasons). */
function asAlertItem(item: KitItemRow, row: KitAlertRow, kev: KevIndex | null): AlertItem {
  const k = kev?.get(row.cve_id);
  const reason = row.confidence === "affected" ? "version_in_range" : row.detected_version ? "partial_version" : "version_unknown";
  return {
    host: `kit:${item.id}`,
    scanId: null,
    scannedAt: row.matched_at,
    match: { cveId: row.cve_id, tech: `kit:${item.id}`, product: kitProductName(item), detectedVersion: row.detected_version, packagedBy: null, tier: row.confidence, reason },
    kev: { cveId: row.cve_id, vendorProject: null, product: null, vulnerabilityName: k?.vulnerabilityName ?? null, dateAdded: row.kev_date_added ?? "", ransomware: k?.ransomware ?? false },
    kit: { itemId: item.id, name: kitItemName(item), catalogueId: item.catalogue_id },
  };
}

export function toClientItem(item: KitItemRow, alerts: KitAlertRow[], kev: KevIndex | null, now: Date): ClientKitItem {
  const entry = catalogueEntry(item.catalogue_id);
  return {
    id: item.id,
    name: kitItemName(item),
    product: kitProductName(item),
    catalogueId: item.catalogue_id,
    category: entry?.category ?? "other",
    categoryLabel: entry ? KIT_CATEGORY_LABELS[entry.category] : "Other",
    otherName: item.other_name,
    label: item.label,
    model: item.model,
    version: item.version,
    quantity: item.quantity,
    notes: item.notes,
    createdAt: item.created_at,
    versionUpdatedAt: item.version_updated_at,
    checkStatus: item.check_status,
    checkNote: item.check_note,
    checkedAt: item.checked_at,
    eol: item.eol,
    alerts: alerts
      .filter((a) => a.kit_item_id === item.id)
      .map((a) => {
        const ai = asAlertItem(item, a, kev);
        return {
          id: a.id,
          cveId: a.cve_id,
          confidence: a.confidence,
          vulnerabilityName: ai.kev.vulnerabilityName,
          ransomware: ai.kev.ransomware,
          kevDateAdded: a.kev_date_added,
          matchedAt: a.matched_at,
          detectedVersion: a.detected_version,
          state: alertState(a, now),
          daysOpen: daysOpen(a, now),
          daysToPatch: daysToPatch(a),
          patchedOn: a.patched_on,
          note: a.resolution_note,
          clearedAt: a.cleared_at,
          why: kitEvidenceSentence(ai),
          steps: alertSteps(ai),
        };
      })
      .sort((x, y) => Number(x.daysToPatch !== null) - Number(y.daysToPatch !== null) || y.matchedAt.localeCompare(x.matchedAt)),
  };
}

type DeviceRow = {
  os_name: string | null;
  os_version: string | null;
  patch_status: string;
  last_match: { status?: string; coverage?: { softwareTotal?: number; softwareChecked?: number } | null; cves?: Array<{ id?: string; cveIds?: string[] }>; osEol?: { cycle?: string; state?: string; eolDate?: string | null } | null } | null;
};

/** Whether finding no known-exploited CVE on this device means anything. */
const fullyChecked = (match: DeviceRow["last_match"]) => match?.status === "checked" && (match.coverage?.softwareChecked ?? 0) > 0;

/** The device agent's inventory, grouped by operating system. Its matching is the agent's; this only counts and flags KEV ids. */
export function groupDevices(rows: DeviceRow[], kev: KevIndex | null): DeviceGroup[] {
  const groups = new Map<string, DeviceGroup>();
  for (const r of rows) {
    const os = [r.os_name, r.os_version].filter(Boolean).join(" ") || "Not reported yet";
    const g = groups.get(os) ?? { os, count: 0, kevCves: kev ? [] : null, osEol: null, failing: 0, neverReported: 0, unchecked: 0 };
    g.count++;
    if (r.patch_status === "fails") g.failing++;
    if (r.patch_status === "never_reported") g.neverReported++;
    else if (!fullyChecked(r.last_match)) g.unchecked++;
    const eol = r.last_match?.osEol;
    if (eol?.state && eol.cycle) g.osEol = { cycle: eol.cycle, state: eol.state, eolDate: eol.eolDate ?? null };
    if (kev && g.kevCves) {
      for (const c of r.last_match?.cves ?? []) {
        // A distribution's release notice covers many CVEs, listed beside its own id.
        for (const id of [c?.id, ...(c?.cveIds ?? [])]) if (id && kev.has(id) && !g.kevCves.includes(id)) g.kevCves.push(id);
      }
    }
    groups.set(os, g);
  }
  return [...groups.values()].sort((a, b) => b.count - a.count || a.os.localeCompare(b.os));
}

const EMPTY_EVIDENCE: KitWatchEvidence = summariseKitWatch([], [], new Date(0));

/** Everything the Kit Watch page shows. Throws on an unexpected read error; enabled:false before 088. */
export async function loadKitView(supabase: SupabaseClient, ownerId: string, kev: KevIndex | null, now: Date): Promise<KitView> {
  const { data: items, error } = await supabase.from("kit_items").select(KIT_ITEM_COLUMNS).eq("owner", ownerId).order("created_at", { ascending: true });
  if (error) {
    if (isMissingSchemaError(error)) return { enabled: false, items: [], devices: { total: 0, groups: [] }, evidence: EMPTY_EVIDENCE, kevAvailable: kev !== null };
    throw error;
  }
  const rows = (items ?? []) as KitItemRow[];
  let alerts: KitAlertRow[] = [];
  if (rows.length > 0) {
    const res = await supabase.from("emerging_threat_alerts").select(KIT_ALERT_COLUMNS).eq("owner", ownerId).not("kit_item_id", "is", null).order("matched_at", { ascending: false });
    if (res.error) throw res.error;
    alerts = (res.data ?? []) as KitAlertRow[];
  }

  // The device agent (086) is optional: no table, or no devices, is just none.
  const dev = await supabase.from("agent_devices").select("os_name, os_version, patch_status, last_match").eq("owner", ownerId).is("revoked_at", null);
  if (dev.error && !isMissingSchemaError(dev.error)) throw dev.error;
  const deviceRows = (dev.error ? [] : dev.data ?? []) as DeviceRow[];

  return {
    enabled: true,
    items: rows.map((r) => toClientItem(r, alerts, kev, now)),
    devices: { total: deviceRows.length, groups: groupDevices(deviceRows, kev) },
    evidence: summariseKitWatch(rows, alerts, now),
    kevAvailable: kev !== null,
  };
}

/** One item, owner-scoped; null when it isn't theirs. */
export async function loadOwnedItem(supabase: SupabaseClient, ownerId: string, id: string): Promise<{ item: KitItemRow | null; error: { message?: string; code?: string } | null }> {
  const { data, error } = await supabase.from("kit_items").select(KIT_ITEM_COLUMNS).eq("id", id).eq("owner", ownerId).maybeSingle();
  return { item: (data as KitItemRow | null) ?? null, error };
}

/** Category labels for the picker, in the order the page shows them. */
export const CATEGORY_ORDER: KitCategory[] = ["firewall_vpn", "router", "nas", "cctv", "printer", "operating_system", "business_software", "remote_access"];
export { KIT_CATEGORY_LABELS };
