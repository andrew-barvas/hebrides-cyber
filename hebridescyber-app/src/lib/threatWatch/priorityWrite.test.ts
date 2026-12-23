import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { readAllById } from "../pagedRead";
import { refreshPriorities, refreshPrioritiesQuietly, registerRef } from "./priorityWrite";
import { buildSnapshot, threatDraftSchema } from "./catalogue";
import { STARTER_THREATS } from "./starters";
import { memoryDb, type MemoryDb } from "./testDb";

const NOW = new Date("2026-12-16T12:00:00Z");
const draft = threatDraftSchema.parse(STARTER_THREATS[0].draft);
const snapshot = buildSnapshot(draft, { version: 1, publishedAt: "2026-12-10T00:00:00Z" });
let db: MemoryDb;
const exposure = (id: string, asset_id: string, over: Record<string, unknown> = {}) => ({
  id, owner: "o1", threat_id: "t1", asset_id, verdict: "exposed", confidence: "medium", status: "open", check_error: null, priority: 0, priority_reason: "", last_changed_at: "then", ...over,
});

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = memoryDb({
    threats: [{ id: "t1", slug: draft.slug, status: "published", current_version: 1 }],
    threat_versions: [{ id: "v1", threat_id: "t1", version: 1, snapshot }],
    threat_cves: [{ id: "c1", threat_id: "t1", cve_id: snapshot.cves[0], kev_date_added: "2026-12-09", kev_ransomware: false, epss: "0.9" }],
    threat_assets: [
      { id: "web", owner: "o1", kind: "web_host", asset_key: "shop.example" },
      { id: "svc", owner: "o1", kind: "service", asset_key: "shop.example:443/tcp" },
      { id: "dev", owner: "o1", kind: "device", asset_key: "device:1" },
      { id: "kit", owner: "o1", kind: "kit_item", asset_key: "kit:1" },
    ],
    assets: [
      { id: "r1", owner: "o1", kind: "web_host", asset_key: "shop.example", criticality: "high", environment: "production", context_updated_at: "2026-12-01", internet_facing_manual: null },
      { id: "r2", owner: "o1", kind: "device", asset_key: "device:1", criticality: "low", environment: null, context_updated_at: "2026-12-01", internet_facing_manual: null },
      { id: "r3", owner: "o1", kind: "kit_item", asset_key: "kit:1", criticality: "normal", environment: null, context_updated_at: null, internet_facing_manual: true },
    ],
    monitored_targets: [],
    threat_exposures: [exposure("e1", "web"), exposure("e2", "svc"), exposure("e3", "dev"), exposure("e4", "kit"), exposure("e5", "web", { owner: "o2" })],
    threat_exposure_mitigations: [],
  });
});
afterEach(() => {
  vi.restoreAllMocks();
});

const reasons = () => Object.fromEntries(db.rows("threat_exposures").map((e) => [e.id, e.priority_reason]));

describe("refreshPriorities", () => {
  it("scores every kind of asset from the register, and a service from its website's entry", async () => {
    expect(await refreshPriorities(db.client, "o1", { now: NOW })).toEqual({ ok: true, changed: 4 });
    const r = reasons();
    expect(r.e1).toContain("KEV listed, on a high-criticality site, host is live");
    expect(r.e2).toContain("on an internet-facing service (port 443), on a high-criticality site");
    expect(r.e3).toContain("on a low-criticality device");
    expect(r.e4).toContain("on an internet-facing kit item");
    expect(r.e5).toBe(""); // Another account's.
    // A new score isn't a change to the exposure itself.
    expect(db.rows("threat_exposures").every((e) => e.last_changed_at === "then")).toBe(true);
    expect(await refreshPriorities(db.client, "o1", { now: NOW })).toEqual({ ok: true, changed: 0 });
  });

  it("touches only what it's asked to", async () => {
    expect(await refreshPriorities(db.client, "o1", { now: NOW, exposureIds: ["e1"] })).toEqual({ ok: true, changed: 1 });
    expect(await refreshPriorities(db.client, "o1", { now: NOW, assetIds: ["dev"] })).toEqual({ ok: true, changed: 1 });
    expect(await refreshPriorities(db.client, "o1", { exposureIds: [] })).toEqual({ ok: true, changed: 0 });
    expect(reasons().e2).toBe("");
  });

  it("a mitigation lowers it, and removing the mitigation puts it back", async () => {
    await refreshPriorities(db.client, "o1", { now: NOW });
    const before = db.rows("threat_exposures")[0].priority as number;
    db.rows("threat_exposure_mitigations").push({ id: "m1", owner: "o1", exposure_id: "e1", removed_at: null });
    await refreshPriorities(db.client, "o1", { now: NOW });
    expect(db.rows("threat_exposures")[0].priority).toBeLessThan(before);
    expect(reasons().e1).toContain("a mitigation is in place");
    db.rows("threat_exposure_mitigations")[0].removed_at = NOW.toISOString();
    await refreshPriorities(db.client, "o1", { now: NOW });
    expect(db.rows("threat_exposures")[0].priority).toBe(before);
  });

  it("ranks a threat taken off the board at 0", async () => {
    await refreshPriorities(db.client, "o1", { now: NOW });
    db.rows("threats")[0].status = "retired";
    expect(await refreshPriorities(db.client, "o1", { now: NOW })).toMatchObject({ ok: true, changed: 4 });
    expect(db.rows("threat_exposures")[0].priority).toBe(0);
  });

  it.each(["threats", "threat_versions", "threat_assets", "assets", "monitored_targets", "threat_exposure_mitigations"])("keeps the old scores when %s can't be read", async (table) => {
    db.fail({ table, op: "select", message: "boom" });
    expect((await refreshPriorities(db.client, "o1", { now: NOW })).ok).toBe(false);
    expect(Object.values(reasons()).every((r) => r === "")).toBe(true);
    await expect(refreshPrioritiesQuietly(db.client, "o1", { now: NOW })).resolves.toBeUndefined();
  });

  it("does nothing before its migration, and reports a write that fails", async () => {
    db.fail({ table: "threat_exposures", op: "select", message: "no column priority", code: "42703", once: true });
    expect(await refreshPriorities(db.client, "o1")).toMatchObject({ ok: true, changed: 0 });
    db.fail({ table: "threat_exposures", op: "select", message: "boom", once: true });
    expect((await refreshPriorities(db.client, "o1")).ok).toBe(false);
    db.fail({ table: "threat_exposures", op: "update", message: "boom" });
    expect((await refreshPriorities(db.client, "o1")).ok).toBe(false);
  });
});

describe("helpers", () => {
  it("registerRef sends a service to its website", () => {
    expect(registerRef("service", "shop.example:443/tcp")).toEqual({ kind: "web_host", key: "shop.example" });
    expect(registerRef("device", "device:1")).toEqual({ kind: "device", key: "device:1" });
  });

  it("readAllById reads past a server that caps its pages", async () => {
    const all = Array.from({ length: 2501 }, (_, i) => ({ id: String(i).padStart(5, "0") }));
    const r = await readAllById((after) => Promise.resolve({ data: all.filter((x) => !after || x.id > after).slice(0, 1000), error: null }));
    expect(r.ok && r.rows).toHaveLength(2501);
    expect(await readAllById(() => Promise.resolve({ data: null, error: { message: "boom" } }))).toMatchObject({ ok: false });
  });
});
