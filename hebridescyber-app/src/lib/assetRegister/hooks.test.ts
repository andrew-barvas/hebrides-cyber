import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ScanResults } from "../scanners";
import { observeDevice, observeInventoryHost, observeKitItem, observeMonitoredTarget, kitLabel } from "./observe";
import { reachedHosts, registerEasmHosts, registerScanHosts, scanHostnames } from "./hooks";
import { createFakeDb } from "./testFakeDb";

const O = "owner-1";
const now = new Date("2026-12-14T12:00:00Z");

const results = (over: Record<string, unknown> = {}) =>
  ({ recon: { status: "checked", subdomains: [{ name: "shop.example" }, { name: "api.shop.example" }] }, headers: { status: "checked" }, ...over }) as unknown as ScanResults;

let errorSpy: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  errorSpy.mockRestore();
});

describe("observe", () => {
  it("turns each source row into one observation", () => {
    expect(observeMonitoredTarget({ id: "mt1", target_url: "https://Shop.Example/", criticality: "high", environment: "moon" })).toMatchObject({
      assetKey: "shop.example",
      source: "monitored_target",
      seenAt: null,
      context: { criticality: "high", environment: null },
    });
    expect(observeMonitoredTarget({ id: "mt1", target_url: "not a url" })).toBeNull();
    expect(observeInventoryHost({ id: "i", hostname: "bad host", last_seen_at: null })).toBeNull();
    expect(observeInventoryHost({ id: "i", hostname: "a.example", last_seen_at: "x" }, "easm", "crt.sh", "2026-12-01")).toMatchObject({ source: "easm", discoveredVia: "crt.sh", reachedAt: "2026-12-01" });
    expect(observeDevice({ id: "d1", name: "", last_seen_at: null, revoked_at: "2026-12-01" })).toMatchObject({ assetKey: "device:d1", label: "Unnamed device", revokedAt: "2026-12-01" });
    expect(observeKitItem({ id: "k1", label: null, model: null, catalogue_id: null, other_name: "Printer" })).toMatchObject({ assetKey: "kit:k1", label: "Printer" });
  });

  it("names kit by label, then model, then the catalogue or free-text name", () => {
    expect(kitLabel({ id: "k", label: "Front desk", model: "X1", catalogue_id: null, other_name: "Y" })).toBe("Front desk");
    expect(kitLabel({ id: "k", label: null, model: "X1", catalogue_id: null, other_name: "Y" })).toBe("X1");
    expect(kitLabel({ id: "k", label: null, model: null, catalogue_id: null, other_name: "Y" })).toBe("Y");
  });
});

describe("scanHostnames", () => {
  it("prefers Subfinder's list over recon's, as syncAssetInventory does", () => {
    const ext = { subdomains: { status: "completed", subdomains: [{ host: "www.shop.example" }, { host: "shop.example" }] } };
    expect(scanHostnames("https://shop.example", results(), ext)).toEqual({ root: "shop.example", hosts: ["shop.example", "www.shop.example"], via: "subfinder" });
    expect(scanHostnames("https://shop.example", results(), undefined)).toEqual({ root: "shop.example", hosts: ["shop.example", "api.shop.example"], via: "recon" });
    expect(scanHostnames("https://shop.example", results({ recon: { status: "error" } }), undefined)).toEqual({ root: "shop.example", hosts: ["shop.example"], via: null });
    expect(scanHostnames("nope", results(), undefined)).toEqual({ root: null, hosts: [], via: null });
  });
});

describe("reachedHosts", () => {
  it("counts the root only when the HTTP checks ran, plus httpx's live hosts", () => {
    const ext = { httpx: { status: "completed", results: [{ input: "API.shop.example" }, { host: "cdn.shop.example" }, {}] } };
    expect([...reachedHosts("shop.example", results(), ext)].sort()).toEqual(["api.shop.example", "cdn.shop.example", "shop.example"]);
    expect([...reachedHosts("shop.example", results({ headers: { status: "error" } }), undefined)]).toEqual([]);
  });
});

describe("registerScanHosts", () => {
  it("links the scan's hosts with how they were found and the root's evidence", async () => {
    const db = createFakeDb({
      asset_inventory: [
        { id: "i1", owner: O, hostname: "shop.example", last_seen_at: now.toISOString() },
        { id: "i2", owner: O, hostname: "api.shop.example", last_seen_at: now.toISOString() },
        { id: "i3", owner: O, hostname: "easm-only.shop.example", last_seen_at: now.toISOString() },
      ],
    });
    await registerScanHosts(db.client, O, "https://shop.example", results(), undefined, now);
    const keys = db.tables.assets.map((a) => a.asset_key).sort();
    expect(keys).toEqual(["api.shop.example", "shop.example"]);
    expect(db.tables.assets.find((a) => a.asset_key === "shop.example")).toMatchObject({ internet_facing_derived: true });
    expect(db.tables.asset_sources.find((s) => s.source_id === "i2")).toMatchObject({ source: "scan_inventory", discovered_via: "recon" });
    expect(db.tables.asset_sources.find((s) => s.source_id === "i1")).toMatchObject({ discovered_via: null });
  });

  it("never throws", async () => {
    const db = createFakeDb();
    db.failures.asset_inventory = { message: "down" };
    await expect(registerScanHosts(db.client, O, "https://shop.example", results(), undefined, now)).resolves.toBeUndefined();
    expect(errorSpy).toHaveBeenCalled();
    await expect(registerScanHosts(db.client, O, "bad", results(), undefined, now)).resolves.toBeUndefined();
  });
});

describe("registerEasmHosts", () => {
  it("links new hosts as EASM sources with their discovery method", async () => {
    const db = createFakeDb({ asset_inventory: [{ id: "i9", owner: O, hostname: "vpn.shop.example", last_seen_at: now.toISOString() }] });
    await registerEasmHosts(db.client, O, new Map([["vpn.shop.example", "crt.sh"]]), now);
    expect(db.tables.asset_sources).toEqual([expect.objectContaining({ source: "easm", source_id: "i9", discovered_via: "crt.sh" })]);
  });

  it("does nothing for no hosts, and never throws", async () => {
    const db = createFakeDb();
    await registerEasmHosts(db.client, O, new Map(), now);
    expect(db.calls).toHaveLength(0);
    db.failures.asset_inventory = { message: "down" };
    await expect(registerEasmHosts(db.client, O, new Map([["a.example", "dns-brute"]]), now)).resolves.toBeUndefined();
    expect(errorSpy).toHaveBeenCalled();
  });
});
