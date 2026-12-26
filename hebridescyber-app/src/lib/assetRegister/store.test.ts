import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from "vitest";
import {
  loadExistingAssets,
  mirrorTargetContext,
  reconcileOwner,
  recordObservations,
  recordSyncRuns,
  syncDevice,
  syncInventoryHosts,
  syncKitItem,
  syncKitItemDeleted,
  syncMonitoredHosts,
} from "./store";
import { createFakeDb, type FakeDb } from "./testFakeDb";
import { pagedAnswer } from "../threatWatch/testDb";

const O = "owner-1";
const now = new Date("2026-12-14T12:00:00Z");
const daysAgo = (d: number) => new Date(now.getTime() - d * 86_400_000).toISOString();

function seeded(): FakeDb {
  return createFakeDb({
    monitored_targets: [
      { id: "mt1", owner: O, target_url: "https://shop.example", criticality: "high", environment: "production" },
      { id: "mt2", owner: O, target_url: "http://shop.example", criticality: "normal", environment: null },
      { id: "mt3", owner: O, target_url: "https://blog.example", criticality: "low", environment: null },
      { id: "mtX", owner: "someone-else", target_url: "https://other.example", criticality: "high", environment: null },
    ],
    asset_inventory: [
      { id: "inv1", owner: O, hostname: "shop.example", last_seen_at: daysAgo(1) },
      { id: "inv2", owner: O, hostname: "api.shop.example", last_seen_at: daysAgo(2) },
      { id: "inv3", owner: O, hostname: "old.shop.example", last_seen_at: daysAgo(40) },
      { id: "inv4", owner: O, hostname: "not a host!", last_seen_at: daysAgo(1) },
    ],
    agent_devices: [
      { id: "d1", owner: O, name: "Reception PC", last_seen_at: daysAgo(1), revoked_at: null },
      { id: "d2", owner: O, name: "Old laptop", last_seen_at: daysAgo(30), revoked_at: daysAgo(3) },
    ],
    kit_items: [{ id: "k1", owner: O, label: null, model: "RT-AX88U", catalogue_id: "asus-router", other_name: null }],
    assets: [],
    asset_sources: [],
    asset_events: [],
    asset_sync_runs: [],
  });
}

const assets = (db: FakeDb) => db.tables.assets.filter((a) => a.owner === O);
const asset = (db: FakeDb, key: string) => db.tables.assets.find((a) => a.asset_key === key)!;
const sourcesOf = (db: FakeDb, key: string) => db.tables.asset_sources.filter((s) => s.asset_id === asset(db, key).id);

let errorSpy: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  errorSpy.mockRestore();
});

describe("reconcileOwner: the phase 1 back-fill", () => {
  it("gives every monitored site, inventory host, device and kit item exactly one asset", async () => {
    const db = seeded();
    const r = await reconcileOwner(db.client, O, now);
    expect(r.ok).toBe(true);
    expect(assets(db).map((a) => a.asset_key).sort()).toEqual(
      ["api.shop.example", "blog.example", "device:d1", "device:d2", "kit:k1", "old.shop.example", "shop.example"].sort()
    );
    expect(sourcesOf(db, "shop.example").map((s) => s.source).sort()).toEqual(["monitored_target", "monitored_target", "scan_inventory"]);
    expect(asset(db, "shop.example")).toMatchObject({ criticality: "high", environment: "production", status: "active" });
    expect(asset(db, "shop.example").context_updated_at ?? null).toBeNull();
    expect(asset(db, "blog.example")).toMatchObject({ criticality: "low", status: "unknown", status_reason: "never_observed" });
    expect(asset(db, "old.shop.example")).toMatchObject({ status: "unknown", status_reason: "not_seen_recently" });
    expect(asset(db, "device:d2")).toMatchObject({ status: "unknown", status_reason: "source_removed", label: "Old laptop" });
    expect(asset(db, "kit:k1")).toMatchObject({ status: "active", label: "RT-AX88U" });
    expect(db.tables.asset_events.filter((e) => e.kind === "first_seen")).toHaveLength(7);
    expect(db.tables.assets.some((a) => a.owner === "someone-else")).toBe(false);
  });

  it("writes nothing on a second run with no source change", async () => {
    const db = seeded();
    await reconcileOwner(db.client, O, now);
    const before = JSON.stringify([db.tables.assets, db.tables.asset_sources, db.tables.asset_events]);
    db.calls.length = 0;
    const r = await reconcileOwner(db.client, O, now);
    expect(r.applied).toEqual({ inserted: 0, updated: 0, sources: 0, events: 0 });
    expect(JSON.stringify([db.tables.assets, db.tables.asset_sources, db.tables.asset_events])).toBe(before);
    expect(db.calls.some((c) => c.op !== "select")).toBe(false);
  });

  it("leaves every asset and source unchanged when a source read fails", async () => {
    const db = seeded();
    await reconcileOwner(db.client, O, now);
    const before = JSON.stringify([db.tables.assets, db.tables.asset_sources]);
    db.tables.kit_items = [];
    db.tables.agent_devices = [];
    db.failures.kit_items = { message: "timeout" };
    db.failures.agent_devices = { message: "timeout" };
    const r = await reconcileOwner(db.client, O, new Date(now.getTime() + 60_000));
    expect(r.ok).toBe(false);
    expect(r.failedSources.sort()).toEqual(["agent_device", "kit_item"]);
    expect(JSON.stringify([db.tables.assets, db.tables.asset_sources])).toBe(before);
  });

  it("skips a source whose table doesn't exist yet, neither complete nor failed", async () => {
    const db = seeded();
    db.failures.agent_devices = { code: "42P01", message: "relation does not exist" };
    const r = await reconcileOwner(db.client, O, now);
    expect(r.ok).toBe(true);
    expect(r.completeSources).not.toContain("agent_device");
    expect(r.failedSources).not.toContain("agent_device");
  });

  it("reads monitored targets without context before migration 067", async () => {
    const db = seeded();
    const realFrom = db.client.from.bind(db.client);
    let targetReads = 0;
    (db.client as unknown as { from: (t: string) => unknown }).from = (t: string) => {
      if (t === "monitored_targets") {
        targetReads++;
        const answer = targetReads === 1 ? pagedAnswer(null, { code: "42703", message: "column does not exist" }) : pagedAnswer([{ id: "mt1", target_url: "https://shop.example" }]);
        return { select: () => ({ eq: () => answer }) };
      }
      return realFrom(t);
    };
    const r = await reconcileOwner(db.client, O, now);
    expect(r.completeSources).toContain("monitored_target");
    expect(asset(db, "shop.example").criticality).toBe("normal");
  });

  it("reports the register itself being unreadable", async () => {
    const db = seeded();
    db.failures.assets = { message: "down" };
    const r = await reconcileOwner(db.client, O, now);
    expect(r).toMatchObject({ ok: false, applied: null });
  });

  it("reports a failed write without claiming success", async () => {
    const db = seeded();
    db.failures.asset_events = { message: "disk full" };
    const r = await reconcileOwner(db.client, O, now);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/asset_events/);
  });

  it("refreshes an EASM link from the inventory row rather than adding a scan link", async () => {
    const db = seeded();
    await recordObservations(db.client, O, [{ kind: "web_host", assetKey: "api.shop.example", label: "api.shop.example", source: "easm", sourceId: "inv2", discoveredVia: "crt.sh", seenAt: daysAgo(5) }], { now });
    await reconcileOwner(db.client, O, now);
    expect(sourcesOf(db, "api.shop.example").map((s) => [s.source, s.last_seen_at])).toEqual([["easm", daysAgo(2)]]);
  });
});

describe("recordSyncRuns", () => {
  it("counts failures in a row and asks for one alert on the third", async () => {
    const db = seeded();
    const failing = { ok: false, completeSources: ["monitored_target" as const], failedSources: ["kit_item" as const], applied: null };
    expect(await recordSyncRuns(db.client, O, failing, now)).toEqual([]);
    expect(await recordSyncRuns(db.client, O, failing, now)).toEqual([]);
    expect(await recordSyncRuns(db.client, O, failing, now)).toEqual(["kit_item"]);
    expect(await recordSyncRuns(db.client, O, failing, now)).toEqual([]);
    const kit = db.tables.asset_sync_runs.find((r) => r.source === "kit_item")!;
    expect(kit).toMatchObject({ error_count: 4, last_error_at: now.toISOString() });
    const ok = { ok: true, completeSources: ["kit_item" as const], failedSources: [], applied: null };
    await recordSyncRuns(db.client, O, ok, now);
    expect(db.tables.asset_sync_runs.find((r) => r.source === "kit_item")).toMatchObject({ error_count: 0, last_ok_at: now.toISOString(), last_error_at: now.toISOString() });
  });

  it("does nothing when the table can't be read", async () => {
    const db = seeded();
    db.failures.asset_sync_runs = { message: "x" };
    expect(await recordSyncRuns(db.client, O, { ok: false, completeSources: [], failedSources: ["kit_item"], applied: null }, now)).toEqual([]);
  });
});

describe("hooks", () => {
  it("register a device on enrolment, then on report, then on revocation", async () => {
    // syncDevice reads the real clock, so pin it to this file's `now`; otherwise "seen today" goes stale a week after 14 Dec.
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(now);
    onTestFinished(() => {
      vi.useRealTimers();
    });
    const db = seeded();
    await syncDevice(db.client, O, { id: "d9", name: "New PC", last_seen_at: null, revoked_at: null });
    expect(asset(db, "device:d9")).toMatchObject({ status: "unknown", status_reason: "never_observed" });
    await syncDevice(db.client, O, { id: "d9", name: "New PC", last_seen_at: daysAgo(0), revoked_at: null });
    expect(asset(db, "device:d9")).toMatchObject({ status: "active" });
    await syncDevice(db.client, O, { id: "d9", name: "New PC", last_seen_at: daysAgo(0), revoked_at: daysAgo(0) });
    expect(asset(db, "device:d9")).toMatchObject({ status: "unknown", status_reason: "source_removed" });
    expect(db.tables.asset_events.filter((e) => e.asset_id === asset(db, "device:d9").id).map((e) => e.kind)).toEqual([
      "first_seen",
      "status_changed",
      "source_removed",
      "status_changed",
    ]);
  });

  it("register a kit item, follow its relabel, and keep it unknown when deleted", async () => {
    const db = seeded();
    await syncKitItem(db.client, O, { id: "k2", label: "Office NAS", model: null, catalogue_id: null, other_name: "NAS" });
    await syncKitItem(db.client, O, { id: "k2", label: "Main NAS", model: null, catalogue_id: null, other_name: "NAS" });
    expect(asset(db, "kit:k2")).toMatchObject({ label: "Main NAS", status: "active" });
    await syncKitItemDeleted(db.client, O, "k2");
    expect(asset(db, "kit:k2")).toMatchObject({ status: "unknown", status_reason: "source_removed" });
    expect(sourcesOf(db, "kit:k2")[0]).toMatchObject({ removed_reason: "deleted" });
  });

  it("sync a host's monitored targets as a complete set, removing a deleted one", async () => {
    const db = seeded();
    await syncMonitoredHosts(db.client, O, ["https://shop.example"]);
    expect(asset(db, "shop.example")).toMatchObject({ criticality: "high" });
    expect(sourcesOf(db, "shop.example")).toHaveLength(2);
    db.tables.monitored_targets = db.tables.monitored_targets.filter((t) => t.id !== "mt1");
    await syncMonitoredHosts(db.client, O, ["shop.example"]);
    expect(sourcesOf(db, "shop.example").find((s) => s.source_id === "mt1")).toMatchObject({ removed_reason: "deleted" });
    expect(asset(db, "shop.example").criticality).toBe("normal");
  });

  it("ignore hosts that aren't hostnames, and report a failed target read", async () => {
    const db = seeded();
    expect(await syncMonitoredHosts(db.client, O, ["::::"])).toBe(true);
    db.failures.monitored_targets = { message: "down" };
    expect(await syncMonitoredHosts(db.client, O, ["shop.example"])).toBe(false);
  });

  it("record scan hosts with how they were found and the root's evidence", async () => {
    const db = seeded();
    await syncInventoryHosts(db.client, O, [{ id: "inv1", hostname: "shop.example", last_seen_at: daysAgo(0) }, { id: "inv2", hostname: "api.shop.example", last_seen_at: daysAgo(0) }], {
      discoveredVia: (r) => (r.hostname === "shop.example" ? null : "subfinder"),
      rootHost: "shop.example",
      rootReachedAt: daysAgo(0),
    });
    expect(asset(db, "shop.example")).toMatchObject({ internet_facing_derived: true, internet_facing_derived_at: daysAgo(0) });
    expect(asset(db, "api.shop.example").internet_facing_derived).toBeNull();
    expect(sourcesOf(db, "api.shop.example")[0]).toMatchObject({ discovered_via: "subfinder" });
  });

  it("do nothing, quietly, before the migration", async () => {
    const db = seeded();
    db.failures.assets = { code: "42P01", message: "relation does not exist" };
    expect(await syncDevice(db.client, O, { id: "d1", name: "PC", last_seen_at: null, revoked_at: null })).toBe(false);
    expect(errorSpy).not.toHaveBeenCalled();
  });

  it("log and swallow any other failure", async () => {
    const db = seeded();
    db.failures.asset_sources = { message: "down" };
    expect(await syncKitItem(db.client, O, { id: "k1", label: "Router", model: null, catalogue_id: null, other_name: "R" })).toBe(false);
    expect(errorSpy).toHaveBeenCalled();
  });

  it("do nothing for no observations", async () => {
    const db = seeded();
    expect(await recordObservations(db.client, O, [])).toBe(true);
    expect(db.calls).toHaveLength(0);
  });
});

describe("reconcileOwner and found hosts", () => {
  it("never adds a host the customer rejected, and keeps when a host was first seen", async () => {
    const db = createFakeDb({
      asset_inventory: [
        { id: "i1", owner: O, hostname: "mine.example", first_seen_at: "2026-01-05T00:00:00.000Z", last_seen_at: daysAgo(1), review_state: "accepted" },
        { id: "i2", owner: O, hostname: "not-mine.example", first_seen_at: daysAgo(3), last_seen_at: daysAgo(1), review_state: "rejected" },
      ],
    });
    expect((await reconcileOwner(db.client, O, new Date(daysAgo(0)))).ok).toBe(true);
    expect(db.tables.assets.map((a) => a.asset_key)).toEqual(["mine.example"]);
    expect(db.tables.assets[0].first_seen_at).toBe("2026-01-05T00:00:00.000Z");
  });
});

describe("loadExistingAssets", () => {
  it("pages through every asset and its links", async () => {
    const db = seeded();
    for (let i = 0; i < 1005; i++) db.tables.assets.push({ id: `a-${String(i).padStart(5, "0")}`, owner: O, kind: "web_host", asset_key: `h${i}.example`, label: `h${i}.example`, status: "active", criticality: "normal" });
    db.tables.asset_sources.push({ id: "src-1", asset_id: "a-01000", owner: O, source: "scan_inventory", source_id: "x", first_linked_at: daysAgo(1) });
    const all = await loadExistingAssets(db.client, O);
    expect(all).toHaveLength(1005);
    expect(all.find((a) => a.id === "a-01000")?.sources).toHaveLength(1);
    const some = await loadExistingAssets(db.client, O, [{ kind: "web_host", key: "h3.example" }, { kind: "device", key: "device:none" }]);
    expect(some.map((a) => a.assetKey)).toEqual(["h3.example"]);
  });
});

describe("mirrorTargetContext", () => {
  it("writes the context onto every monitored target for the host, and only those", async () => {
    const db = seeded();
    expect(await mirrorTargetContext(db.client, O, "shop.example", { criticality: "low", environment: "staging" })).toBe(2);
    expect(db.tables.monitored_targets.filter((t) => t.owner === O).map((t) => [t.id, t.criticality, t.environment])).toEqual([
      ["mt1", "low", "staging"],
      ["mt2", "low", "staging"],
      ["mt3", "low", null],
    ]);
    expect(await mirrorTargetContext(db.client, O, "nothing.example", { criticality: "low", environment: null })).toBe(0);
  });

  it("throws when it can't read or write the targets", async () => {
    const db = seeded();
    db.failures.monitored_targets = { message: "down" };
    await expect(mirrorTargetContext(db.client, O, "shop.example", { criticality: "low", environment: null })).rejects.toThrow();
  });
});

describe("listRegisterOwners", () => {
  it("collects every account with something to track, skipping tables that don't exist", async () => {
    const db = seeded();
    db.tables.kit_items.push({ id: "k9", owner: "owner-2", label: null, model: null, catalogue_id: null, other_name: "X" });
    db.failures.agent_devices = { code: "42P01", message: "missing" };
    const { listRegisterOwners } = await import("./store");
    expect(await listRegisterOwners(db.client)).toEqual(["owner-1", "owner-2", "someone-else"]);
  });

  it("throws on any other failure", async () => {
    const db = seeded();
    db.failures.kit_items = { message: "down" };
    const { listRegisterOwners } = await import("./store");
    await expect(listRegisterOwners(db.client)).rejects.toThrow(/kit_items/);
  });
});
