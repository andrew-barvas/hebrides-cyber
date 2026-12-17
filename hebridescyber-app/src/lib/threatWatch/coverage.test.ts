import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { GAP_LIST_MAX, loadCoverage } from "./coverage";
import { memoryDb, type MemoryDb } from "./testDb";

const NOW = new Date("2026-12-16T12:00:00Z");
const ago = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString();
let db: MemoryDb;
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = memoryDb({
    monitored_targets: [
      { id: "m1", owner: "o", target_url: "https://fresh.example/" },
      { id: "m2", owner: "o", target_url: "https://never.example" },
      { id: "m3", owner: "o", target_url: "https://rechecked.example" },
    ],
    threat_assets: [
      { id: "a1", owner: "o", kind: "web_host", asset_key: "old.example", last_seen_at: ago(20) },
      { id: "a2", owner: "o", kind: "web_host", asset_key: "fresh.example", last_seen_at: ago(1) },
    ],
    scans: [
      { id: "s1", owner: "o", target_url: "https://fresh.example", status: "completed", created_at: ago(1) },
      { id: "s2", owner: "o", target_url: "https://old.example", status: "completed", created_at: ago(20) },
      { id: "s3", owner: "o", target_url: "https://never.example", status: "failed", created_at: ago(1) },
      { id: "s4", owner: "o", target_url: "https://rechecked.example", status: "completed", created_at: ago(1) },
    ],
    threat_rechecks: [{ id: "r1", owner: "o", scan_job_id: "j", scan_id: "s4", requested_at: ago(1) }],
    agent_devices: [
      { id: "d1", owner: "o", name: "Laptop", last_seen_at: ago(8), revoked_at: null },
      { id: "d2", owner: "o", name: "Desk", last_seen_at: ago(1), revoked_at: null },
      { id: "d3", owner: "o", name: "New", last_seen_at: null, revoked_at: null },
      { id: "d4", owner: "o", name: "Gone", last_seen_at: ago(90), revoked_at: ago(80) },
    ],
    kit_items: [
      { id: "k1", owner: "o", catalogue_id: null, other_name: "Old router", label: null, model: null, version: null },
      { id: "k2", owner: "o", catalogue_id: null, other_name: "Switch", label: null, model: null, version: "1.2" },
    ],
  });
  db.functions.threat_exposure_groups = (a) =>
    JSON.stringify(a.p_filters) === '{"verdict":["error"]}' && a.p_group === "asset"
      ? [{ group_key: "a9", group_label: "broken.example", total: 2, exposed: 0, possibly: 0, overdue: 0, top_priority: 0 }]
      : [];
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("loadCoverage", () => {
  it("lists what we can't see, the longest unseen first", async () => {
    const c = await loadCoverage(db.client, "o", NOW);
    expect(c.complete).toBe(true);
    expect(Object.fromEntries(c.gaps.map((g) => [g.kind, g.items.map((i) => i.label)]))).toEqual({
      // A failed scan and a "check it's fixed" are not a scan of the site.
      sites: ["never.example", "rechecked.example", "old.example"],
      devices: ["New", "Laptop"],
      kit: ["Old router"],
      errors: ["broken.example"],
    });
  });

  it.each([
    ["monitored_targets", "sites"],
    ["threat_assets", "sites"],
    ["scans", "sites"],
    ["agent_devices", "devices"],
    ["kit_items", "kit"],
    ["rpc", "errors"],
  ])("a %s that can't be read is unknown, not none, and leaves the rest", async (table, kind) => {
    db.fail({ table, op: table === "rpc" ? "threat_exposure_groups" : "select", message: "boom" });
    const c = await loadCoverage(db.client, "o", NOW);
    expect(c.complete).toBe(false);
    expect(c.gaps.filter((g) => g.total === null).map((g) => g.kind)).toEqual([kind]);
  });

  it("counts them all but lists only so many", async () => {
    db.tables.monitored_targets = Array.from({ length: GAP_LIST_MAX + 5 }, (_, i) => ({ id: `m${i}`, owner: "o", target_url: `https://n${i}.example` }));
    db.tables.threat_assets = [];
    const c = await loadCoverage(db.client, "o", NOW);
    expect([c.gaps[0].total, c.gaps[0].items.length]).toEqual([GAP_LIST_MAX + 5, GAP_LIST_MAX]);
  });
});
