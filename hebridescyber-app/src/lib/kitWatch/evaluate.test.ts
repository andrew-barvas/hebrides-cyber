import { describe, expect, it, vi } from "vitest";
import { createCveIndex, type CveMatchRow } from "@/lib/cveIndex";
import type { EolEntry } from "@/lib/scanners/endOfLife";
import { countingStore, eolVerdictFor, evaluateKitItem, kitCpeTechs, kitItemName, kitObservation, kitProductName, type EvaluateDeps, type KitItem } from "./evaluate";
import { catalogueEntry } from "./catalogue";
import { FRESH_INDEX_STATE, criterion, kevIndex, memoryIndex, memoryStore } from "./testFixtures";

const NOW = new Date("2026-12-03T12:00:00Z");

const item = (over: Partial<KitItem> = {}): KitItem => ({
  id: "11111111-1111-4111-8111-111111111111",
  owner: "owner-1",
  catalogue_id: "fortinet-fortigate",
  other_name: null,
  label: null,
  model: null,
  version: "7.2.4",
  ...over,
});

const FORTIOS_EOL: EolEntry[] = [
  { cycle: "7.4", eol: "2028-11-11" },
  { cycle: "7.2", eol: "2026-09-30" },
  { cycle: "7.0", eol: "2025-09-30" },
];

const MATCHES: CveMatchRow[] = [
  criterion("CVE-2024-21762", "o", "fortinet", "fortios", { start_including: "7.2.0", end_excluding: "7.2.7" }),
  criterion("CVE-2023-27997", "o", "fortinet", "fortios", { start_including: "7.2.0", end_excluding: "7.2.5" }),
  // In range but not on the KEV list: never an alert.
  criterion("CVE-2099-0001", "o", "fortinet", "fortios", { start_including: "7.0.0", end_excluding: "7.4.0" }),
  // Only vulnerable alongside something else.
  criterion("CVE-2024-23113", "o", "fortinet", "fortios", { start_including: "7.2.0", end_excluding: "7.2.8", conditional: true }),
  criterion("CVE-2024-47575", "o", "draytek", "vigor2865_firmware", { end_excluding: "4.4.5.1" }),
];

const KEV = kevIndex([
  ["CVE-2024-21762", { dateAdded: "2024-02-09", vulnerabilityName: "Fortinet FortiOS Out-of-Bound Write", ransomware: true }],
  ["CVE-2023-27997", { dateAdded: "2023-06-13" }],
  ["CVE-2024-23113", { dateAdded: "2024-10-09" }],
  ["CVE-2024-47575", { dateAdded: "2024-10-23" }],
]);

function deps(over: Partial<EvaluateDeps> = {}): EvaluateDeps {
  const counting = countingStore(memoryStore(MATCHES));
  return {
    cveIndex: createCveIndex(counting.store, { now: NOW }),
    criteriaCount: counting.criteriaCount,
    kev: KEV,
    fetchEolProduct: vi.fn(async (p: string) => (p === "fortios" ? FORTIOS_EOL : null)),
    now: NOW,
    ...over,
  };
}

describe("evaluateKitItem: known-exploited flaws", () => {
  it("alerts only on KEV CVEs the version is inside, strongest evidence first", async () => {
    const ev = await evaluateKitItem(item(), deps());
    expect(ev.status).toBe("checked");
    expect(ev.matches.map((m) => [m.cveId, m.tier, m.reason])).toEqual([
      ["CVE-2024-23113", "possibly_affected", "platform_specific"],
      ["CVE-2024-21762", "affected", "version_in_range"],
      ["CVE-2023-27997", "affected", "version_in_range"],
    ]);
    expect(ev.matches.find((m) => m.cveId === "CVE-2024-21762")).toMatchObject({ ransomware: true, vulnerabilityName: "Fortinet FortiOS Out-of-Bound Write" });
  });

  it("finds nothing for a fixed version, and says it checked", async () => {
    const ev = await evaluateKitItem(item({ version: "7.4.4" }), deps());
    expect(ev.status).toBe("checked");
    expect(ev.matches).toEqual([]);
  });

  it("calls a partial version it can't place 'possibly affected'", async () => {
    const ev = await evaluateKitItem(item({ version: "7.2" }), deps());
    expect(ev.matches.map((m) => m.reason)).toContain("partial_version");
    expect(ev.matches.every((m) => m.tier === "possibly_affected")).toBe(true);
  });

  it("needs a version before saying anything about KEV", async () => {
    const ev = await evaluateKitItem(item({ version: null }), deps());
    expect(ev.status).toBe("version_needed");
    expect(ev.note).toMatch(/Add the fortios version/i);
    expect(ev.matches).toEqual([]);
  });

  it("needs a model for model-filed kit, and rejects text that can't be one", async () => {
    expect((await evaluateKitItem(item({ catalogue_id: "draytek-vigor", model: null, version: "4.4.3" }), deps())).status).toBe("version_needed");
    const bad = await evaluateKitItem(item({ catalogue_id: "draytek-vigor", model: "AP 903", version: "4.4.3" }), deps());
    expect(bad.status).toBe("model_unknown");
    expect(bad.note).toMatch(/doesn't look like a DrayTek model/);
  });

  it("matches a model's firmware, and says when NVD has never heard of the model", async () => {
    const ok = await evaluateKitItem(item({ catalogue_id: "draytek-vigor", model: "Vigor 2865", version: "4.4.3" }), deps());
    expect(ok.status).toBe("checked");
    expect(ok.matches.map((m) => m.cveId)).toEqual(["CVE-2024-47575"]);

    const unknown = await evaluateKitItem(item({ catalogue_id: "draytek-vigor", model: "9999", version: "4.4.3" }), deps());
    expect(unknown.status).toBe("model_unknown");
    expect(unknown.note).toMatch(/couldn't find the DrayTek 9999/);
  });

  it("is an error, never clean, when the index can't be used", async () => {
    expect((await evaluateKitItem(item(), deps({ cveIndex: null }))).status).toBe("error");
    const stale = createCveIndex(memoryStore(MATCHES, { ...FRESH_INDEX_STATE, last_success_at: "2026-10-01T00:00:00Z" }), { now: NOW });
    expect((await evaluateKitItem(item(), deps({ cveIndex: stale }))).status).toBe("error");
    const failingCount = vi.fn().mockRejectedValue(new Error("storage down"));
    expect((await evaluateKitItem(item({ catalogue_id: "draytek-vigor", model: "2865", version: "4.4.3" }), deps({ criteriaCount: failingCount }))).status).toBe("error");
  });

  it("asks for a version it can compare", async () => {
    const ev = await evaluateKitItem(item({ version: "build-latest" }), deps());
    expect(ev.status).toBe("version_needed");
    expect(ev.note).toMatch(/can't compare "build-latest"/);
  });

  it("leaves free-text items for mapping by hand", async () => {
    const ev = await evaluateKitItem(item({ catalogue_id: null, other_name: "Buffalo LinkStation" }), deps());
    expect(ev).toEqual({ status: "not_checked", note: expect.stringMatching(/map them by hand/), matches: [], eol: null });
  });

  it("lists cloud services and model-less printers without a check", async () => {
    expect((await evaluateKitItem(item({ catalogue_id: "xero", version: null }), deps())).status).toBe("not_checked");
    const printer = await evaluateKitItem(item({ catalogue_id: "hp-printer", version: null }), deps());
    expect(printer.status).toBe("not_checked");
    expect(printer.note).toMatch(/per-model/);
  });
});

describe("evaluateKitItem: end of life", () => {
  it("places the version in the vendor's support calendar", async () => {
    expect((await evaluateKitItem(item({ version: "7.0.12" }), deps())).eol).toEqual({ product: "fortios", cycle: "7.0", state: "unsupported", eolDate: "2025-09-30" });
    expect((await evaluateKitItem(item({ version: "7.4.4" }), deps())).eol).toEqual({ product: "fortios", cycle: "7.4", state: "supported", eolDate: null });
  });

  it("uses a fixed cycle for Windows feature releases, with or without a build", async () => {
    const windows: EolEntry[] = [{ cycle: "10-22h2", eol: "2025-10-14" }];
    const ev = await evaluateKitItem(item({ catalogue_id: "windows-10-22h2", version: null }), deps({ fetchEolProduct: async () => windows }));
    expect(ev.status).toBe("version_needed");
    expect(ev.eol).toEqual({ product: "windows", cycle: "10-22h2", state: "unsupported", eolDate: "2025-10-14" });
  });

  it("checks end-of-life-only items once the date is known", async () => {
    const office: EolEntry[] = [{ cycle: "2019", eol: "2025-10-14" }, { cycle: "2024", eol: "2029-10-09" }];
    const ev = await evaluateKitItem(item({ catalogue_id: "microsoft-office", version: "2019" }), deps({ fetchEolProduct: async () => office }));
    expect(ev.status).toBe("checked");
    expect(ev.eol?.state).toBe("unsupported");
    expect(ev.note).toMatch(/by edition/);
    const missing = await evaluateKitItem(item({ catalogue_id: "microsoft-office", version: null }), deps({ fetchEolProduct: async () => office }));
    expect(missing.status).toBe("version_needed");
  });

  it("keeps the last verdict when endoflife.date can't be reached, and says so", async () => {
    const ev = await evaluateKitItem(item({ version: "7.4.4" }), deps({ fetchEolProduct: async () => null }));
    expect(ev.eol).toBeUndefined();
    expect(ev.note).toMatch(/couldn't reach endoflife.date/);
    expect(ev.status).toBe("checked");
  });

  it("says when a version can't be placed in the calendar", async () => {
    const ev = await evaluateKitItem(item({ version: "9.9.1" }), deps());
    expect(ev.eol).toBeNull();
    expect(ev.note).toMatch(/couldn't place version "9.9.1"/);
  });

  it("eolVerdictFor answers null where no cycle applies", () => {
    expect(eolVerdictFor(catalogueEntry("synology-dsm")!, "7.2", [], NOW)).toBeNull();
    expect(eolVerdictFor(catalogueEntry("fortinet-fortigate")!, null, FORTIOS_EOL, NOW)).toBeNull();
    expect(eolVerdictFor(catalogueEntry("windows-11-24h2")!, null, [], NOW)).toBeNull();
  });
});

describe("names and the emerging-threat view", () => {
  it("names an item by label, catalogue entry, then free text", () => {
    expect(kitItemName(item({ label: "Office firewall" }))).toBe("Office firewall");
    expect(kitItemName(item())).toBe("Fortinet FortiGate firewall (FortiOS)");
    expect(kitItemName(item({ catalogue_id: null, other_name: "Mystery box" }))).toBe("Mystery box");
    expect(kitItemName(item({ catalogue_id: null }))).toBe("Unnamed item");
    expect(kitProductName(item({ catalogue_id: "draytek-vigor", model: "2865" }))).toBe("DrayTek Vigor router, model 2865");
    expect(kitProductName(item({ catalogue_id: null, other_name: null, model: "x" }))).toBe("Unnamed item");
  });

  it("turns an item into one TechObservation keyed by its id", () => {
    const obs = kitObservation(item({ catalogue_id: "windows-11-24h2", version: "26100.4652" }))!;
    expect(obs.observation).toEqual({ tech: "kit:11111111-1111-4111-8111-111111111111", version: "10.0.26100.4652", packagedBy: null, source: "fingerprint", reportedVulnerable: false });
    expect(kitObservation(item({ catalogue_id: "xero" }))).toBeNull();
    expect(kitObservation(item({ catalogue_id: null }))).toBeNull();
    expect(kitObservation(item({ catalogue_id: "draytek-vigor", model: null }))).toBeNull();
  });

  it("maps each CPE to every item that uses it", () => {
    const a = item({ id: "a" });
    const b = item({ id: "b", label: "Second" });
    const map = kitCpeTechs([a, b, item({ id: "c", catalogue_id: "xero" })]);
    expect(map.get("o:fortinet:fortios")).toEqual(["kit:a", "kit:b"]);
    expect(map.size).toBe(1);
  });

  it("countingStore counts criteria per product and shares reads", async () => {
    const store = memoryStore(MATCHES);
    const spy = vi.spyOn(store, "readMatches");
    const counting = countingStore(store);
    expect(await counting.criteriaCount("DrayTek", "Vigor2865_firmware")).toBe(1);
    expect(await counting.criteriaCount("draytek", "vigor2865_firmware")).toBe(1);
    expect(spy).toHaveBeenCalledTimes(1);
    expect(await counting.store.readState()).toEqual(FRESH_INDEX_STATE);
    expect((await counting.store.readRecords(["CVE-2024-47575"])).length).toBe(1);
  });

  it("countingStore retries a product whose read failed", async () => {
    const store = memoryStore([]);
    let calls = 0;
    store.readMatches = async () => {
      calls++;
      if (calls === 1) throw new Error("blip");
      return [];
    };
    const counting = countingStore(store);
    await expect(counting.criteriaCount("x", "y")).rejects.toThrow("blip");
    expect(await counting.criteriaCount("x", "y")).toBe(0);
  });

  it("memoryIndex helper agrees with the index", async () => {
    const r = await memoryIndex(MATCHES).lookup({ vendor: "fortinet", product: "fortios", part: "o", version: "7.2.4" });
    expect(r.status).toBe("checked");
  });
});
