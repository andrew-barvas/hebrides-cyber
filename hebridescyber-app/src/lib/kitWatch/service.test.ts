import { describe, expect, it, vi } from "vitest";

vi.mock("@/lib/scanners/threatIntel", async (orig) => ({ ...(await orig<typeof import("@/lib/scanners/threatIntel")>()), loadKev: vi.fn(async () => null) }));
vi.mock("@/lib/objectStore", async (orig) => ({ ...(await orig<typeof import("@/lib/objectStore")>()), cveIndexObjectStore: vi.fn(async () => ({ get: async () => null, put: async () => {} })) }));

import type { KitItemRow } from "./job";
import type { KitAlertRow } from "./patchEvidence";
import { checkItemNow, groupDevices, loadKitView, loadOwnedItem, requestDeps, toClientItem } from "./service";
import { criterion, fakeSupabase, kevIndex, memoryStore } from "./testFixtures";

const NOW = new Date("2026-12-03T12:00:00Z");
const OWNER = "owner-1";

const row = (over: Partial<KitItemRow> = {}): KitItemRow => ({
  id: "item-1",
  owner: OWNER,
  catalogue_id: "fortinet-fortigate",
  other_name: null,
  label: "Office firewall",
  model: null,
  version: "7.2.4",
  quantity: 1,
  notes: null,
  created_at: "2026-11-01T00:00:00Z",
  updated_at: "2026-11-01T00:00:00Z",
  version_updated_at: null,
  check_status: "checked",
  check_note: null,
  checked_at: "2026-12-03T06:00:00Z",
  eol: null,
  eol_notified_at: null,
  ...over,
});

const alert = (over: Partial<KitAlertRow> = {}): KitAlertRow => ({
  id: "alert-1",
  kit_item_id: "item-1",
  cve_id: "CVE-2024-21762",
  confidence: "affected",
  product: "Fortinet FortiGate firewall (FortiOS)",
  detected_version: "7.2.4",
  kev_date_added: "2024-02-09",
  matched_at: "2026-11-25T09:00:00Z",
  notified_at: "2026-11-25T09:00:00Z",
  patched_on: null,
  resolution_note: null,
  resolved_at: null,
  cleared_at: null,
  ...over,
});

const KEV = kevIndex([["CVE-2024-21762", { vulnerabilityName: "FortiOS out-of-bounds write", ransomware: true }], ["CVE-2023-1", {}]]);

describe("toClientItem", () => {
  it("shapes the item and its alerts, open first, with plain-English copy", () => {
    const item = toClientItem(
      row(),
      [alert({ id: "fixed", patched_on: "2026-11-27", matched_at: "2026-11-26T00:00:00Z" }), alert(), alert({ id: "other", kit_item_id: "item-2" }), alert({ id: "maybe", confidence: "possibly_affected", detected_version: null, cve_id: "CVE-2023-1", matched_at: "2026-11-30T00:00:00Z" })],
      KEV,
      NOW
    );
    expect(item).toMatchObject({ id: "item-1", name: "Office firewall", product: "Fortinet FortiGate firewall (FortiOS)", category: "firewall_vpn", categoryLabel: "Firewall or VPN" });
    expect(item.alerts.map((a) => a.id)).toEqual(["maybe", "alert-1", "fixed"]);
    const open = item.alerts[1];
    expect(open).toMatchObject({ state: "open", daysOpen: 8, daysToPatch: null, vulnerabilityName: "FortiOS out-of-bounds write", ransomware: true });
    expect(open.why).toBe("You told us Office firewall is Fortinet FortiGate firewall (FortiOS) version 7.2.4, which is inside the version range listed as vulnerable.");
    expect(open.steps[0]).toMatch(/System > Firmware/);
    expect(item.alerts[0].why).toMatch(/but not which version/);
    expect(item.alerts[0].steps[0]).toMatch(/Check the exact fortios version/i);
    expect(item.alerts[2]).toMatchObject({ state: "patched", daysToPatch: 1 });
  });

  it("files free text under Other and copes without the KEV list", () => {
    const item = toClientItem(row({ catalogue_id: null, other_name: "Buffalo NAS", label: null }), [alert()], null, NOW);
    expect(item).toMatchObject({ name: "Buffalo NAS", category: "other", categoryLabel: "Other" });
    expect(item.alerts[0].vulnerabilityName).toBeNull();
    expect(item.alerts[0].steps.length).toBeGreaterThan(0);
  });
});

describe("groupDevices", () => {
  const CHECKED = { status: "checked", coverage: { softwareTotal: 80, softwareChecked: 6 } };

  it("counts devices whose check hasn't run, didn't finish, or covered nothing", () => {
    const device = (last_match: Parameters<typeof groupDevices>[0][number]["last_match"], patch_status = "unknown") => ({ os_name: "Fedora", os_version: "43", patch_status, last_match });
    const unchecked = (...rows: ReturnType<typeof device>[]) => groupDevices(rows, KEV)[0].unchecked;
    expect(unchecked(device({ ...CHECKED, cves: [] }))).toBe(0);
    expect(unchecked(device(null))).toBe(1);
    expect(unchecked(device({ ...CHECKED, status: "partial", cves: [] }))).toBe(1);
    expect(unchecked(device({ status: "checked", coverage: { softwareTotal: 900, softwareChecked: 0 }, cves: [] }))).toBe(1);
    // Already counted as not reported: said once.
    expect(unchecked(device(null, "never_reported"))).toBe(0);
    expect(unchecked(device({ ...CHECKED, cves: [] }), device(null), device({ cves: [] }))).toBe(2);
  });

  it("groups agent devices by OS and flags only KEV CVEs", () => {
    const groups = groupDevices(
      [
        { os_name: "Windows 11 Pro", os_version: "10.0.22631", patch_status: "fails", last_match: { ...CHECKED, cves: [{ id: "CVE-2024-21762" }, { id: "CVE-2099-9" }], osEol: { cycle: "11-23h2-w", state: "unsupported", eolDate: "2025-11-11" } } },
        { os_name: "Windows 11 Pro", os_version: "10.0.22631", patch_status: "passes", last_match: { ...CHECKED, cves: [{ id: "CVE-2024-21762" }] } },
        { os_name: null, os_version: null, patch_status: "never_reported", last_match: null },
      ],
      KEV
    );
    expect(groups).toEqual([
      { os: "Windows 11 Pro 10.0.22631", count: 2, kevCves: ["CVE-2024-21762"], osEol: { cycle: "11-23h2-w", state: "unsupported", eolDate: "2025-11-11" }, failing: 1, neverReported: 0, unchecked: 0 },
      { os: "Not reported yet", count: 1, kevCves: [], osEol: null, failing: 0, neverReported: 1, unchecked: 0 },
    ]);
    expect(groupDevices([{ os_name: "macOS", os_version: "15.1", patch_status: "passes", last_match: null }], null)[0].kevCves).toBeNull();
  });

  it("flags a known-exploited CVE anywhere in a release notice, once per group", () => {
    // AlmaLinux and Rocky Linux publish only notices, each covering many CVEs.
    const cves = [{ id: "ALSA-2024:1", cveIds: ["CVE-2099-1", "CVE-2024-21762"] }, { id: "ALSA-2024:2", cveIds: ["CVE-2024-21762"] }, { id: "ALSA-2024:3" }];
    const groups = groupDevices([{ os_name: "AlmaLinux", os_version: "9.4", patch_status: "at_risk", last_match: { cves } }], KEV);
    expect(groups[0].kevCves).toEqual(["CVE-2024-21762"]);
  });
});

describe("loadKitView", () => {
  it("returns items, alerts, devices and evidence", async () => {
    const { client, calls } = fakeSupabase((c) => {
      if (c.table === "kit_items") return { data: [row()] };
      if (c.table === "emerging_threat_alerts") return { data: [alert()] };
      if (c.table === "agent_devices") return { data: [{ os_name: "macOS", os_version: "15.1", patch_status: "passes", last_match: null }] };
      return {};
    });
    const view = await loadKitView(client, OWNER, KEV, NOW);
    expect(view.enabled).toBe(true);
    expect(view.items).toHaveLength(1);
    expect(view.devices.total).toBe(1);
    expect(view.evidence).toMatchObject({ itemsTracked: 1, openAlerts: 1 });
    expect(view.kevAvailable).toBe(true);
    expect(calls.every((c) => c.filters.some(([k, col, v]) => k === "eq" && col === "owner" && v === OWNER))).toBe(true);
  });

  it("is disabled before migration 088, skips the ledger with no items, and tolerates no device table", async () => {
    const before = fakeSupabase(() => ({ error: { code: "42P01", message: "missing" } }));
    expect((await loadKitView(before.client, OWNER, null, NOW)).enabled).toBe(false);

    const empty = fakeSupabase((c) => (c.table === "agent_devices" ? { error: { code: "42P01", message: "missing" } } : { data: [] }));
    const view = await loadKitView(empty.client, OWNER, null, NOW);
    expect(view.items).toEqual([]);
    expect(view.devices).toEqual({ total: 0, groups: [] });
    expect(empty.calls.some((c) => c.table === "emerging_threat_alerts")).toBe(false);
  });

  it("throws on unexpected read errors", async () => {
    await expect(loadKitView(fakeSupabase(() => ({ error: { message: "boom" } })).client, OWNER, null, NOW)).rejects.toMatchObject({ message: "boom" });
    const ledger = fakeSupabase((c) => (c.table === "kit_items" ? { data: [row()] } : { error: { message: "ledger" } }));
    await expect(loadKitView(ledger.client, OWNER, null, NOW)).rejects.toMatchObject({ message: "ledger" });
    const devices = fakeSupabase((c) => (c.table === "kit_items" ? { data: [] } : { error: { message: "devices" } }));
    await expect(loadKitView(devices.client, OWNER, null, NOW)).rejects.toMatchObject({ message: "devices" });
  });
});

describe("checkItemNow", () => {
  const deps = { kev: KEV, openIndexStore: async () => memoryStore([criterion("CVE-2024-21762", "o", "fortinet", "fortios", { start_including: "7.2.0", end_excluding: "7.2.7" })]), fetchEolProduct: async () => [], now: NOW };

  it("checks, saves and records what the customer is about to see", async () => {
    const { client, calls } = fakeSupabase((c) => (c.table === "emerging_threat_alerts" && c.op === "select" ? { data: [] } : {}));
    const { item, error } = await checkItemNow(client, row({ check_status: "pending" }), deps);
    expect(error).toBeNull();
    expect(item).toMatchObject({ check_status: "checked", checked_at: NOW.toISOString() });
    expect(calls.map((c) => `${c.table}:${c.op}`)).toEqual(["kit_items:update", "emerging_threat_alerts:select", "emerging_threat_alerts:upsert", "emerging_threat_alerts:update"]);
  });

  it("stamps end of life as seen, and leaves the item pending without the KEV list or on a failed save", async () => {
    const eolDeps = { ...deps, fetchEolProduct: async () => [{ cycle: "7.2", eol: "2026-09-30" }] };
    const { item } = await checkItemNow(fakeSupabase((c) => (c.op === "select" ? { data: [] } : {})).client, row({ check_status: "pending" }), eolDeps);
    expect(item.eol_notified_at).toBe(NOW.toISOString());

    const pending = row({ check_status: "pending" });
    expect(await checkItemNow(fakeSupabase().client, pending, { ...deps, kev: null })).toEqual({ item: pending, error: "KEV feed unavailable" });
    const failed = await checkItemNow(fakeSupabase(() => ({ error: { message: "x" } })).client, pending, deps);
    expect(failed.item).toBe(pending);
    expect(failed.error).toMatch(/could not save its check/);
  });
});

describe("requestDeps and loadOwnedItem", () => {
  it("opens the index from object storage lazily", async () => {
    const d = await requestDeps(fakeSupabase().client, NOW);
    expect(d.kev).toBeNull();
    expect(d.now).toBe(NOW);
    const store = await d.openIndexStore();
    expect(await store.readState()).toBeNull();
  });

  it("reads one owner-scoped item", async () => {
    const { client, calls } = fakeSupabase(() => ({ data: row() }));
    expect((await loadOwnedItem(client, OWNER, "item-1")).item?.id).toBe("item-1");
    expect(calls[0].filters).toEqual([
      ["eq", "id", "item-1"],
      ["eq", "owner", OWNER],
    ]);
    expect((await loadOwnedItem(fakeSupabase(() => ({ data: null })).client, OWNER, "x")).item).toBeNull();
  });
});
